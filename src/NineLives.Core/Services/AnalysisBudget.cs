using System.Diagnostics;

namespace NineLives.Core.Services;

/// <summary>
/// What one upload may cost, shared by everything inside it, so that archives in archives do not multiply it. Decoded
/// text counts like an unpacked file, because a few kilobytes can expand to many megabytes in either way.
/// </summary>
internal sealed class AnalysisBudget
{
    public const int MaxFiles = 500;
    public const int MaxBytes = 32 * 1024 * 1024;

    public TimeSpan MaxDuration { get; init; } = TimeSpan.FromSeconds(30);

    private readonly long _started = Stopwatch.GetTimestamp();

    public int FilesLeft { get; set; } = MaxFiles;
    public int BytesLeft { get; private set; } = MaxBytes;

    /// <summary>The domains of the organisation. Its own servers are nothing unusual in a file.</summary>
    public IReadOnlyCollection<string> OwnDomains { get; init; } = [];

    /// <summary>
    /// False inside an email that somebody else has attached. The headers of the server that received it are proof, and whoever
    /// attaches an email can have written them.
    /// </summary>
    public bool TrustsHeaders { get; set; } = true;

    /// <summary>The address of the person who has reported the email that is read now.</summary>
    public string? Reporter { get; set; }

    /// <summary>The display name of the person who has reported the email that is read now (from the outer report wrapper only).</summary>
    public string? ReporterName { get; set; }

    /// <summary>When true, <see cref="ReporterName"/> is normalized only immediately after a greeting word.</summary>
    public bool ReporterNameGreetingOnly { get; set; }

    /// <summary>How often a password can be hashed. Each document decides how often it has to be.</summary>
    public int HashRoundsLeft { get; set; } = 1_500_000;

    /// <summary>For the steps of the formulas in all workbooks, of which some can be repeated without an end.</summary>
    public int FormulaWorkLeft { get; set; } = 30_000_000;

    /// <summary>How many Office files are tried with the password that is built into Excel, whatever the others have cost.</summary>
    public int BuiltInTriesLeft { get; set; } = 20;

    /// <summary>What the analyst has entered with the file.</summary>
    public string? EnteredPassword { get; init; }

    /// <summary>True when something could not be opened with any of the passwords.</summary>
    public bool NeedsPassword { get; set; }

    /// <summary>True when something has a password, and files of its kind are not decrypted.</summary>
    public bool HasUnusablePassword { get; set; }

    public bool EnteredPasswordFits { get; private set; }

    /// <summary>What the email with the file names as a password.</summary>
    public IReadOnlyList<string> Passwords { get; set; } = [];

    /// <summary>The passwords that have opened a file, for each that needed one.</summary>
    public Dictionary<byte[], List<string>> OpenedWith { get; } = [];

    public int IndicatorsLeft { get; set; } = IndicatorLimits.MaxPerUpload;

    /// <summary>A safety net. The other limits are meant to be reached first.</summary>
    public bool IsOutOfTime => Stopwatch.GetElapsedTime(_started) > MaxDuration;

    public bool IsUsedUp => FilesLeft <= 0 || BytesLeft <= 0 || IsOutOfTime;

    /// <summary>Pictures are far larger than their files, and most of an email can be pictures. They get an allowance of their own.</summary>
    public long PictureBytesLeft { get; private set; } = 600_000_000;

    /// <summary>What kept the pictures of the file that is read now from being searched completely.</summary>
    public PictureProblem PictureProblems { get; set; }

    public bool TakePicture(long bytes)
    {
        PictureBytesLeft -= bytes;
        return PictureBytesLeft >= 0 && !IsOutOfTime;
    }

    /// <summary>For what a page or a file draws by itself. There is a note when it does not fit.</summary>
    public bool TakeDrawing(long pixels)
    {
        var isTaken = TakePicture(pixels);
        PictureProblems |= isTaken ? PictureProblem.None : PictureProblem.Size;
        return isTaken;
    }

    /// <returns>False when there are not enough left, and then none are taken.</returns>
    public bool TakeHashRounds(int rounds)
    {
        if (rounds < 0 || rounds > HashRoundsLeft || IsOutOfTime)
        {
            return false;
        }

        HashRoundsLeft -= rounds;
        return true;
    }

    public void NoteOpenedWith(byte[] file, string password)
    {
        NotePassword(password);
        var passwords = OpenedWith.TryGetValue(file, out var known) ? known : OpenedWith[file] = [];
        if (!passwords.Contains(password, StringComparer.Ordinal))
        {
            passwords.Add(password);
        }
    }

    public void NotePassword(string password) => EnteredPasswordFits |= password == EnteredPassword;

    /// <returns>False when there was not enough left.</returns>
    public bool Take(long bytes)
    {
        BytesLeft = (int)Math.Max(-1, BytesLeft - bytes);
        return BytesLeft >= 0;
    }
}

[Flags]
internal enum PictureProblem
{
    None = 0,

    /// <summary>A picture is of a kind that is not read.</summary>
    Kind = 1,

    /// <summary>There is more than is read.</summary>
    Size = 2,

    /// <summary>There are parts of a code that cannot be read.</summary>
    Parts = 4
}

/// <summary>What the analysis could not see. A file with such a finding is never called benign.</summary>
public static class AnalysisGap
{
    /// <summary>Every such finding ends like this. The console also looks for it to list what was not checked.</summary>
    public const string Marker = "may have been missed";

    public static bool IsIn(string finding) => finding.Contains(Marker, StringComparison.Ordinal);
}
