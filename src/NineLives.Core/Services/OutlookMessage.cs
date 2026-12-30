using System.Buffers.Binary;
using System.Globalization;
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
    private const string DisplayedTo = "0E04";
    private const string DisplayedCc = "0E03";
    private const string PlainBody = "1000";
    private const string RichBody = "1009";
    private const string MessageId = "1035";
    private const string HtmlBody = "1013";
    private const string AttachmentData = "3701";
    private const string AttachmentShortName = "3704";
    private const string AttachmentName = "3707";
    private const string AttachmentPath = "3708";
    private const string AttachmentLongPath = "370D";
    private const string NamesOfProperties = "__nameid_version1.0";
    private const string Properties = "__properties_version1.0";

    /// <summary>Returns nothing for other compound files, such as old Office documents and installers.</summary>
    public static ParsedEmail? Read(CompoundFile file, AnalysisBudget budget)
    {
        if (file.Root[Properties] is null || Text(file.Root, "001A").Length == 0)
        {
            return null;
        }

        var message = ReadMessage(file.Root, FindReminderSound(file.Root), depth: 0, budget);
        return file.IsIncomplete ? message with { Unread = [.. message.Unread ?? [], "a damaged part of the file"] } : message;
    }

    /// <summary>Reads only the Subject of an Outlook .msg compound file without decoding its body or nested attachments.</summary>
    public static string? ReadSubject(CompoundFile file)
    {
        if (file.Root[Properties] is null || Text(file.Root, "001A").Length == 0)
        {
            return null;
        }

        var subject = Text(file.Root, Subject);
        if (subject.Length > 0)
        {
            return EmailParser.OnOneLine(subject);
        }

        var headers = EmailParser.ReadHeaderText(Text(file.Root, TransportHeaders), out _, out _);
        return headers.FirstOrDefault(h => h.Name.Equals("Subject", StringComparison.OrdinalIgnoreCase)).Value;
    }

    /// <param name="reminderSound">The property with the sound for a reminder, or null when the list of names is damaged.</param>
    private static ParsedEmail ReadMessage(CompoundFile.Storage message, string? reminderSound, int depth, AnalysisBudget budget)
    {
        if (budget.IsUsedUp)
        {
            // Messages in a message can all share one large text
            return new ParsedEmail([], string.Empty, string.Empty, [], IsIncomplete: true);
        }

        var headers = EmailParser.ReadHeaderText(Text(message, TransportHeaders), out var hasUnrecognizedEncoding, out var hasDirectionOverride);
        void AddMissing(string name, string value)
        {
            if (value.Length > 0 && !headers.Any(h => h.Name.Equals(name, StringComparison.OrdinalIgnoreCase)))
            {
                headers.Add((name, EmailParser.OnOneLine(value)));
            }
        }

        // Messages inside an organisation never had internet headers
        var address = Text(message, SenderSmtpAddress) is { Length: > 0 } smtp ? smtp : Text(message, SenderAddress);
        AddMissing("From", address.Contains('@') ? $"\"{Text(message, SenderName)}\" <{address}>" : Text(message, SenderName));
        AddMissing("To", Text(message, DisplayedTo));
        AddMissing("Cc", Text(message, DisplayedCc));
        AddMissing("Subject", Text(message, Subject));
        AddMissing("Message-ID", Text(message, MessageId));

        var text = Text(message, PlainBody);
        var html = Binary(message, HtmlBody) is { } bytes ? Decode(bytes) : Text(message, HtmlBody);
        var attachments = new List<EmailAttachment>();
        OfficeContents? rich = null;
        if (Binary(message, RichBody) is { } compressed)
        {
            // Outlook decides which body it shows, and nothing makes the sender write the same into each of them
            var source = RtfText.Decompress(compressed);
            budget.Take(source.Length);
            var (body, isHtml) = RtfText.Read(source);
            rich = RtfDocument.Read(Encoding.Latin1.GetBytes(source), budget);
            attachments.AddRange(rich.Files.Select(f => new EmailAttachment(f.Name, ReadAll(f.Open))));
            if (isHtml)
            {
                // The links are in the page, and a second time around it for programs that only read rich text
                html = html.Length > 0 ? $"{html}\n{body}" : body;
                rich = rich with { Text = null, Links = [] };
            }
            else if (!HaveSameWords(text, body))
            {
                text = $"{text}\n{body}";
            }

            if (source.Length >= RtfText.MaxOutput)
            {
                rich = rich with { Gap = $"The text of the message is too long to be read completely, so something in it {AnalysisGap.Marker}." };
            }
        }

        var unread = new List<string>();
        var isIncomplete = false;
        foreach (var (_, attachment) in message.Storages.Where(s => s.Key.StartsWith("__attach_version1.0_", StringComparison.OrdinalIgnoreCase)).OrderBy(s => s.Key, StringComparer.OrdinalIgnoreCase))
        {
            var name = Text(attachment, AttachmentName) is { Length: > 0 } longName ? longName : Text(attachment, AttachmentShortName);
            // A number says which form counts. The others are not supposed to be there, so all of them are read.
            var data = Binary(attachment, AttachmentData);
            var inner = attachment.Storages.GetValueOrDefault($"__substg1.0_{AttachmentData}000D");
            var path = Text(attachment, AttachmentLongPath) is { Length: > 0 } longPath ? longPath : Text(attachment, AttachmentPath);
            if (data is { Length: > 0 } || (data is not null && inner is null && path.Length == 0))
            {
                attachments.Add(new EmailAttachment(name.Length > 0 ? name : "unnamed-attachment", data));
            }

            // Only a reference, for example to a file in the cloud. It opens like a link, so it is one.
            text = path.Length > 0 ? $"{text}\n{path}" : text;
            if ((data is null or [] && inner is null && (data is null || path.Length > 0)) || (RtfDocument.IsRemote(path) && !IsStoredHere(attachment)))
            {
                unread.Add(name.Length > 0 ? name : "unnamed-attachment");
            }

            if (inner is null)
            {
                continue;
            }

            if (Text(inner, "001A").Length == 0)
            {
                if (!LegacyOffice.IsPicture(inner))
                {
                    attachments.Add(new EmailAttachment(name.Length > 0 ? name : "embedded object", [], Object: inner));
                }
            }
            else if (depth < MaxDepth)
            {
                attachments.Add(new EmailAttachment(name.Length > 0 ? name : "forwarded-message.msg", [], ReadMessage(inner, reminderSound, depth + 1, budget)));
            }
            else
            {
                isIncomplete = true;
            }
        }

        hasDirectionOverride |=
            CaseExplainer.HasSuspiciousDirectionControl(Text(message, SenderName), allowBalancedRtlFormatting: true)
            || CaseExplainer.HasSuspiciousDirectionControl(Text(message, Subject), allowBalancedRtlFormatting: true)
            || CaseExplainer.HasSuspiciousDirectionControl(text, allowBalancedRtlFormatting: true)
            || EmailParser.HasSuspiciousHtmlDirectionControl(html)
            || attachments.Any(a => CaseExplainer.HasDirectionOverride(a.Name));

        return new ParsedEmail(headers, text, html, attachments, isIncomplete, unread, rich, FindSound(message, reminderSound), HasUnrecognizedEncoding: hasUnrecognizedEncoding, HasDirectionOverride: hasDirectionOverride);
    }

    /// <summary>True when the attachment says that its content is in the message, and not where its path leads.</summary>
    private static bool IsStoredHere(CompoundFile.Storage attachment)
    {
        const int headerLength = 8;
        const int entryLength = 16;
        const uint method = 0x37050003;
        const uint byValue = 1;
        var entries = attachment[Properties] ?? [];
        for (var at = headerLength; at + entryLength <= entries.Length; at += entryLength)
        {
            if (BinaryPrimitives.ReadUInt32LittleEndian(entries.AsSpan(at)) == method)
            {
                return BinaryPrimitives.ReadUInt32LittleEndian(entries.AsSpan(at + 8)) == byValue;
            }
        }

        return false;
    }

    /// <summary>
    /// Properties that were added later have numbers that differ from message to message. A list has the number that each
    /// of them has everywhere (MS-OXMSG 2.2.3).
    /// </summary>
    private static string? FindReminderSound(CompoundFile.Storage message)
    {
        const uint soundFile = 0x851F;
        const int entryLength = 8;
        const int firstNumber = 0x8000;
        if (message.Storages.GetValueOrDefault(NamesOfProperties)?["__substg1.0_00030102"] is not { Length: >= entryLength } list)
        {
            return null;
        }

        for (var at = 0; at + entryLength <= list.Length; at += entryLength)
        {
            // The last bit of the next number says whether it is a name instead
            if (BinaryPrimitives.ReadUInt32LittleEndian(list.AsSpan(at)) == soundFile && (list[at + 4] & 1) == 0)
            {
                return (firstNumber + BinaryPrimitives.ReadUInt16LittleEndian(list.AsSpan(at + 6))).ToString("X4", CultureInfo.InvariantCulture);
            }
        }

        return string.Empty;
    }

    private static string? FindSound(CompoundFile.Storage message, string? reminderSound)
    {
        const string property = "__substg1.0_";
        return reminderSound is not null ? Text(message, reminderSound) is { Length: > 0 } sound ? sound : null
            : message.Streams.Keys.Where(name => name.Length == property.Length + 8 && name[property.Length] is >= '8' and <= '9' or 'A' or 'a')
                .Select(name => Text(message, name.Substring(property.Length, 4))).FirstOrDefault(RtfDocument.IsRemote);
    }

    /// <summary>Outlook writes the same text into both bodies, with other line breaks.</summary>
    private static bool HaveSameWords(string first, string second) =>
        string.Join(' ', first.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)) == string.Join(' ', second.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));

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
