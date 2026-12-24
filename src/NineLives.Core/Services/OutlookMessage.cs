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

    /// <summary>Returns nothing for other compound files, such as old Office documents and installers.</summary>
    public static ParsedEmail? Read(ReadOnlySpan<byte> content) =>
        CompoundFile.Read(content) is { } root && root["__properties_version1.0"] is not null && Text(root, "001A").Length > 0
            ? ReadMessage(root, depth: 0)
            : null;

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
        if (html.Length == 0 && Binary(message, RichBody) is { } compressed)
        {
            var (body, isHtml) = RtfText.Read(RtfText.Decompress(compressed));
            html = isHtml ? body : string.Empty;
            text = isHtml || text.Length > 0 ? text : body;
        }

        var attachments = new List<EmailAttachment>();
        foreach (var (_, attachment) in message.Storages.Where(s => s.Key.StartsWith("__attach_version1.0_", StringComparison.Ordinal)).OrderBy(s => s.Key, StringComparer.Ordinal))
        {
            var name = Text(attachment, AttachmentName) is { Length: > 0 } longName ? longName : Text(attachment, AttachmentShortName);
            if (Binary(attachment, AttachmentData) is { Length: > 0 } data)
            {
                attachments.Add(new EmailAttachment(name.Length > 0 ? name : "unnamed-attachment", data));
            }
            else if (depth < MaxDepth && attachment.Storages.GetValueOrDefault($"__substg1.0_{AttachmentData}000D") is { } inner && Text(inner, "001A").Length > 0)
            {
                attachments.Add(new EmailAttachment(name.Length > 0 ? name : "forwarded-message.msg", [], ReadMessage(inner, depth + 1)));
            }
        }

        return new ParsedEmail(headers, text, html, attachments);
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
