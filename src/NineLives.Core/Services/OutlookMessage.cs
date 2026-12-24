using System.Net;
using System.Text;

namespace NineLives.Core.Services;

/// <summary>Reads an email in Outlook's own format (.msg, MS-OXMSG), which classic Outlook saves.</summary>
internal static class OutlookMessage
{
    private const int MaxDepth = 4;
    private const string Subject = "0037";
    private const string TransportHeaders = "007D";
    private const string SenderName = "0C1A";
    private const string SenderAddress = "0C1F";
    private const string SenderSmtpAddress = "5D01";
    private const string PlainBody = "1000";
    private const string RichBody = "1009";
    private const string HtmlBody = "1013";
    private const string AttachmentData = "3701";
    private const string AttachmentShortName = "3704";
    private const string AttachmentName = "3707";
    private const string AttachmentPath = "3708";
    private const string AttachmentLongPath = "370D";

    /// <summary>Returns nothing for other compound files, such as old Office documents and installers.</summary>
    public static ParsedEmail? Read(CompoundFile file)
    {
        if (file.Root["__properties_version1.0"] is null || Text(file.Root, "001A").Length == 0)
        {
            return null;
        }

        var message = ReadMessage(file.Root, depth: 0);
        return file.IsIncomplete ? message with { Unread = [.. message.Unread ?? [], "a damaged part of the file"] } : message;
    }

    private static ParsedEmail ReadMessage(CompoundFile.Storage message, int depth)
    {
        var headers = EmailParser.ReadHeaderText(Text(message, TransportHeaders));
        void AddMissing(string name, string value)
        {
            if (value.Length > 0 && !headers.Any(h => h.Name.Equals(name, StringComparison.OrdinalIgnoreCase)))
            {
                headers.Add((name, value));
            }
        }

        // Messages inside an organisation never had internet headers
        var address = Text(message, SenderSmtpAddress) is { Length: > 0 } smtp ? smtp : Text(message, SenderAddress);
        AddMissing("From", address.Contains('@') ? $"\"{Text(message, SenderName)}\" <{address}>" : Text(message, SenderName));
        AddMissing("Subject", Text(message, Subject));

        var text = Text(message, PlainBody);
        var html = Binary(message, HtmlBody) is { } bytes ? Decode(bytes) : Text(message, HtmlBody);
        var attachments = new List<EmailAttachment>();
        if (Binary(message, RichBody) is { } compressed)
        {
            // Outlook decides which body it shows, and nothing makes the sender write the same into each of them
            var rich = RtfText.Decompress(compressed);
            var (body, isHtml) = RtfText.Read(rich);
            var document = isHtml ? OfficeContents.None : RtfDocument.Read(Encoding.Latin1.GetBytes(rich), new AnalysisBudget());
            var known = HtmlReader.Read(html).Links.Select(l => l.Target).ToHashSet(StringComparer.Ordinal);
            var links = string.Concat((isHtml ? HtmlReader.Read(body).Links : document.Links).Where(l => !known.Contains(l.Target))
                .Select(l => $"<a href=\"{WebUtility.HtmlEncode(l.Target)}\">{WebUtility.HtmlEncode(l.Text)}</a>"));
            var isOnlyBody = html.Length == 0 && text.Length == 0;
            html = html.Length > 0 ? html + links
                : isHtml ? body
                : links.Length > 0 ? $"<p>{WebUtility.HtmlEncode(isOnlyBody ? body : text)}</p>{links}"
                : string.Empty;
            text = isOnlyBody && !isHtml ? body : text;
            attachments.AddRange(document.Files.Select(f => new EmailAttachment(f.Name, ReadAll(f.Open))));
        }

        var unread = new List<string>();
        var isIncomplete = false;
        foreach (var (_, attachment) in message.Storages.Where(s => s.Key.StartsWith("__attach_version1.0_", StringComparison.OrdinalIgnoreCase)).OrderBy(s => s.Key, StringComparer.OrdinalIgnoreCase))
        {
            var name = Text(attachment, AttachmentName) is { Length: > 0 } longName ? longName : Text(attachment, AttachmentShortName);
            // What is in the message says which form counts, but both can be there
            var data = Binary(attachment, AttachmentData);
            if (data is not null)
            {
                attachments.Add(new EmailAttachment(name.Length > 0 ? name : "unnamed-attachment", data));
            }

            if (attachment.Storages.GetValueOrDefault($"__substg1.0_{AttachmentData}000D") is not { } inner)
            {
                if (data is null)
                {
                    // Only a reference, for example to a file in the cloud. It opens like a link, so it is one.
                    var path = Text(attachment, AttachmentLongPath) is { Length: > 0 } longPath ? longPath : Text(attachment, AttachmentPath);
                    text = $"{text}\n{path}";
                    unread.Add(name.Length > 0 ? name : "unnamed-attachment");
                }
            }
            else if (Text(inner, "001A").Length == 0)
            {
                var (packedName, packed) = inner["\u0001Ole10Native"] is { } native ? LegacyOffice.ReadPackedFile(native, 6)
                    : inner["CONTENTS"] is { } picture && LegacyOffice.IsPicture(picture) ? ("pasted-picture.bmp", [.. "BM"u8, .. new byte[12], .. picture])
                    : (name, inner["Package"]);
                if (packed is not null)
                {
                    attachments.Add(new EmailAttachment(packedName.Length > 0 ? packedName : "embedded file", packed));
                }
                else
                {
                    unread.Add(name.Length > 0 ? name : "embedded object");
                }
            }
            else if (depth < MaxDepth)
            {
                attachments.Add(new EmailAttachment(name.Length > 0 ? name : "forwarded-message.msg", [], ReadMessage(inner, depth + 1)));
            }
            else
            {
                isIncomplete = true;
            }
        }

        return new ParsedEmail(headers, text, html, attachments, isIncomplete, unread);
    }

    private static byte[] ReadAll(Func<Stream>? open)
    {
        using var stream = open?.Invoke() ?? Stream.Null;
        using var content = new MemoryStream();
        stream.CopyTo(content);
        return content.ToArray();
    }

    private static byte[]? Binary(CompoundFile.Storage storage, string property) => storage[$"__substg1.0_{property}0102"];

    private static string Text(CompoundFile.Storage storage, string property)
    {
        var text = storage[$"__substg1.0_{property}001F"] is { } unicode ? Encoding.Unicode.GetString(unicode)
            : storage[$"__substg1.0_{property}001E"] is { } ansi ? Decode(ansi)
            : string.Empty;
        return text.TrimEnd('\0');
    }

    /// <summary>The character set is a number elsewhere in the file. Text that is not UTF-8 is nearly always Windows-1252.</summary>
    private static string Decode(byte[] bytes)
    {
        try
        {
            return new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            return EmailParser.EncodingOf("windows-1252").GetString(bytes);
        }
    }
}
