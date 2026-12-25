using System.IO.Compression;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <summary>
/// Opens files that are protected with a password when it is not a secret. Attackers write it into the email, so that its
/// reader can open the file and a mail filter cannot. Analysts pass on samples with "infected".
/// </summary>
internal static partial class ArchivePasswords
{
    private const int MaxFound = 40;
    private const int MaxCandidates = 60;
    private const int MaxLength = 64;

    private static readonly string[] Usual = ["infected", "malware", "virus", "1234", "12345", "123456", "password"];

    /// <summary>Those to try, the likeliest first. Emails in an email can name many.</summary>
    public static IEnumerable<string> Candidates(AnalysisBudget budget) =>
        (budget.EnteredPassword is { Length: > 0 } entered ? [entered] : Array.Empty<string>()).Concat(budget.Passwords.Take(MaxCandidates - Usual.Length)).Concat(Usual).Distinct(StringComparer.Ordinal);

    /// <summary>What a finding says about the password of a file. The one that was entered can be in use elsewhere.</summary>
    public static string Describe(string kind, IEnumerable<string> passwords, AnalysisBudget budget) =>
        $"The {kind} is protected with a password and was opened with {string.Join(" and ", passwords.Select(p => p == budget.EnteredPassword ? "the one that was entered"
            : $"'{ArchiveInspector.Printable(p)}'{(budget.Passwords.Contains(p) ? ", which the email names" : string.Empty)}"))}.";

    /// <summary>The checksum of ZIP and 7-Zip files (CRC-32).</summary>
    public static uint ChecksumOf(ReadOnlySpan<byte> data, uint checksum = 0)
    {
        checksum = ~checksum;
        foreach (var value in data)
        {
            checksum = ChecksumTable[(byte)(checksum ^ value)] ^ (checksum >> 8);
        }

        return ~checksum;
    }

    /// <summary>Finds what a text could mean as a password: the next few words after "password" and the like.</summary>
    public static List<string> FindIn(string text)
    {
        const int maxWords = 8;
        var found = new List<string>();
        foreach (var words in PasswordInText().Matches(text).Select(m => m.Groups[1].Value.Split([' ', '\t', '\r', '\n', '\u00A0'], StringSplitOptions.RemoveEmptyEntries)))
        {
            foreach (var word in words.Take(maxWords).Where(w => w.Length <= MaxLength))
            {
                // "Password: 'garden!'." The marks around it can belong to it or to the sentence.
                string[] readings = [word.Trim('"', '\'', '\u201C', '\u201D', '\u201E', '\u2018', '\u2019', '(', ')', '[', ']', '<', '>', ':', ',', ';', '.', '*', '`'), word.TrimEnd('.', ',', ';'), word];
                found.AddRange(readings.Where(r => r.Length > 0 && !found.Contains(r, StringComparer.Ordinal)).Distinct(StringComparer.Ordinal));
            }

            if (found.Count >= MaxFound)
            {
                return found.GetRange(0, MaxFound);
            }
        }

        return found;
    }

    /// <summary>Returns the password that opens the smallest protected file in the archive, or null.</summary>
    public static string? FindFor(ZipArchive zip, AnalysisBudget budget)
    {
        const int maxLength = AnalysisBudget.MaxBytes;
        var file = zip.Entries.Where(e => e is { IsEncrypted: true, Length: > 0 and <= maxLength }).MinBy(e => e.Length);
        return file is null ? null : Candidates(budget).FirstOrDefault(password => !budget.IsOutOfTime && Opens(file, password));
    }

    /// <summary>The older method compares only one byte, so every 256th password seems to fit until the file is unpacked.</summary>
    private static bool Opens(ZipArchiveEntry file, string password)
    {
        try
        {
            using var stream = file.Open(password);
            var buffer = new byte[64 * 1024];
            if (file.EncryptionMethod != ZipEncryptionMethod.ZipCrypto)
            {
                // The newer one has a check of its own at the beginning, and another one that proves the whole content
                return stream.Read(buffer, 0, buffer.Length) > 0;
            }

            var checksum = 0u;
            var length = 0L;
            for (int read; (read = stream.Read(buffer, 0, buffer.Length)) > 0; length += read)
            {
                checksum = ChecksumOf(buffer.AsSpan(0, read), checksum);
            }

            return length == file.Length && file.Crc32 == checksum;
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or NotSupportedException or ArgumentException or InvalidOperationException)
        {
            return false;
        }
    }

    private static readonly uint[] ChecksumTable = [.. Enumerable.Range(0, 256).Select(i => Enumerable.Range(0, 8).Aggregate((uint)i, (value, _) => (value & 1) != 0 ? 0xEDB88320 ^ (value >> 1) : value >> 1))];

    [GeneratedRegex(@"\b(?:pass(?:word|code|phrase|wort)?|pwd|pw|pin|code|kennwort|mot de passe|contrase(?:\u00F1|n)a|clave|senha|parola|wachtwoord|has(?:\u0142|l)o|l\u00F6senord|\u043F\u0430\u0440\u043E\u043B\u044C)\b(.{1,120})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline)]
    private static partial Regex PasswordInText();
}
