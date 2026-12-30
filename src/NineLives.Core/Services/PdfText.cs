using System.Buffers;
using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace NineLives.Core.Services;

/// <param name="Text">Names and strings as a PDF reader understands them, one string per line.</param>
/// <param name="Script">Program code that is kept in streams of its own.</param>
/// <param name="Gap">Why something may have been missed, or null when everything could be read.</param>
/// <param name="Codes">What the QR codes in its pictures say.</param>
internal sealed record PdfContents(string Text, string Script, string? Gap, List<string> Codes)
{
    /// <summary>What somebody reads who opens it.</summary>
    public string Shown { get; init; } = string.Empty;

    /// <summary>The pages as they are in the file, with their text in pieces.</summary>
    public string Pages { get; init; } = string.Empty;

    public static readonly PdfContents None = new(string.Empty, string.Empty, null, []);
}

/// <summary>
/// Makes the objects of a PDF searchable. Most generators pack links into compressed object streams, and an attacker can
/// write <c>/JavaScript</c> as <c>/J#61vaScript</c> or an address with octal escapes, so the raw bytes show neither.
/// </summary>
internal static partial class PdfText
{
    private const int MaxStreams = 5000;
    private const int MaxStreamBytes = 4 * 1024 * 1024;
    private const int MaxTotalBytes = 16 * 1024 * 1024;

    // For what the filters read and write along the way. One can produce megabytes that the next one drops.
    private const int MaxWork = 64 * 1024 * 1024;

    // Preparing the decryption takes longer than most strings
    private const int StringWork = 64;
    private const int MaxDictionaryLength = 64 * 1024;
    private const int MaxStringLength = 64 * 1024;

    private const int MaxDrawings = 5000;

    // For all pictures together. Several objects can share the same data.
    private const int MaxPictureWork = 256 * 1024 * 1024;

    // Each string that does not end costs a search for its end, so a file full of them must not get many
    private const int MaxUnfinishedStrings = 100;

    private static readonly string[] ScriptHints = ["app.", "getURL", "launchURL", "submitForm", "eval(", "function", "exportDataObject", "://"];

    public static PdfContents Read(byte[] content, AnalysisBudget budget)
    {
        var reader = new Reader(content, budget);
        reader.Run();
        return reader.Result();
    }

    private sealed class Reader(byte[] file, AnalysisBudget budget)
    {
        private readonly StringBuilder _text = new();
        private readonly StringBuilder _comments = new();
        private readonly PdfShownText _shown = new(() => budget.IsOutOfTime);
        private readonly List<(int Start, int End)> _packed = [];
        private int? _streamNumber;
        private readonly StringBuilder _scripts = new();
        private readonly StringBuilder _pages = new();
        private readonly List<(int Start, string Dictionary, (int, int)? Source, int? Number)> _media = [];
        private readonly PdfDecryption? _decryption = PdfDecryption.Find(file, budget);
        private (int Number, int Generation)? _object;
        private int _settings;
        private int _outputLeft = Math.Min(MaxTotalBytes, Math.Max(0, budget.BytesLeft));
        private int _workLeft = MaxWork;
        private int _unfinishedStrings;
        private int _rejectedStreams;
        private readonly List<string> _codes = [];
        private bool _hasFont;
        private int _drawings;
        private int _pictureWorkLeft = MaxPictureWork;
        private readonly StringBuilder _parts = new();
        private bool _hasText;
        private bool _hasVectorDrawing;
        private bool _isUnreadable;

        public void Run()
        {
            var position = 0;
            var streams = 0;
            while (position < file.Length)
            {
                var (start, dictionary) = NextStream(position);
                var objects = file.AsSpan(position, (start < 0 ? file.Length : start) - position);
                AppendObjects(objects, isInFile: true);

                // Behind the end of the stream before, there is no other end without a stream that was not recognised
                _isUnreadable |= objects[Math.Min(position, 1)..].IndexOf("endstream"u8) >= 0;
                if (start < 0)
                {
                    break;
                }

                if (IsMedia(dictionary))
                {
                    _media.Add((start, dictionary, _object, _streamNumber));
                }
                else if (++streams > MaxStreams)
                {
                    _isUnreadable = true;
                }
                else
                {
                    ReadStream(start, dictionary, _object, _streamNumber);
                }

                var end = file.AsSpan(start).IndexOf("endstream"u8);
                if (end < 0)
                {
                    // Readers go by the length of a stream, so there can be more objects behind its data
                    _isUnreadable = true;
                    AppendObjects(file.AsSpan(start), isInFile: true);
                    break;
                }

                position = start + end;
            }

            // A picture has no text, but nothing keeps a script from using a stream that calls itself a picture. What is
            // left of the budget goes to them, without a note when it is not enough: ordinary files are full of pictures.
            var wasUnreadable = _isUnreadable;
            if (_parts.Length > 0 && _codes.Count == 0)
            {
                // All of them on one sheet. That is no picture of anything when they belong to several pages.
                var problems = budget.PictureProblems;
                AddCodes(PdfDrawing.Draw(_parts.ToString(), budget));
                budget.PictureProblems = problems;
            }

            foreach (var (start, dictionary, source, number) in _media.OrderBy(m => SizeOf(m.Dictionary)))
            {
                if (budget.IsOutOfTime)
                {
                    break;
                }

                ReadStream(start, dictionary, source, number);
                if (PictureStream().IsMatch(dictionary))
                {
                    AddCodes(ReadPicture(start, dictionary, source));
                }
            }

            _isUnreadable = wasUnreadable;
        }

        public PdfContents Result()
        {
            // Objects from a stream are not a part of the object that the stream belongs to
            var all = _text.ToString();
            var objects = new StringBuilder(all.Length);
            var from = 0;
            foreach (var (start, end) in _packed)
            {
                objects.Append(all, from, start - from).Append('\n');
                from = end;
            }

            objects.Append(all, from, all.Length - from);
            var text = _text.Append(_comments).ToString();
            var shown = _shown.Read(objects.ToString(), all);
            budget.Take(text.Length + _scripts.Length + shown.Length);
            var hasReadableText = _hasFont && _hasText && shown.Any(char.IsLetterOrDigit);
            return new PdfContents(text, $"{_scripts}{_pages}",
                IsLocked(text) ? $"The PDF is encrypted, so links and scripts in it {AnalysisGap.Marker}."
                : _media.Any(m => m.Dictionary.Contains("/Image", StringComparison.Ordinal)) && !(_hasFont && (_hasText || _isUnreadable)) ? $"The PDF consists of pictures. {(_codes.Count > 0 ? "Only the QR code in them was" : "No QR code was found in them, and text in pictures is not")} read, so something in them {AnalysisGap.Marker}."
                : (_drawings > 0 || _parts.Length > 0 || _hasVectorDrawing) && !(hasReadableText || _isUnreadable) ? $"The PDF consists of vector drawings with no text. {(_codes.Count > 0 ? "Only the QR code in them was" : "No QR code was found in them, and text drawn as shapes is not")} read, so something in them {AnalysisGap.Marker}."
                : _isUnreadable || _unfinishedStrings >= MaxUnfinishedStrings || _outputLeft <= 0 || budget.IsOutOfTime ? $"Parts of the PDF could not be read, so links and scripts in it {AnalysisGap.Marker}."
                : _shown.IsMostlyUnknown && _codes.Count == 0 ? $"The PDF does not say which letters its text consists of, so what somebody reads in it {AnalysisGap.Marker}."
                : !_shown.IsComplete ? $"The PDF has more text than is searched, so a request in it {AnalysisGap.Marker}."
                : StaticArtifactAnalyzer.DescribeProblems(budget.PictureProblems, "in the PDF").FirstOrDefault(), _codes)
            { Shown = shown, Pages = _pages.ToString() };
        }

        private static int NumberIn(string dictionary, string name, string abbreviation, int otherwise)
        {
            var entries = PictureNumber().Matches(dictionary);
            var entry = entries.FirstOrDefault(m => m.Groups["name"].Value == name) ?? entries.FirstOrDefault(m => m.Groups["name"].Value == abbreviation);
            return entry is not null && int.TryParse(entry.Groups["value"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var value) ? value : otherwise;
        }

        /// <summary>A code is smaller than a photo, so what is small comes first.</summary>
        private static long SizeOf(string dictionary) => (long)NumberIn(dictionary, "Width", "W", 0) * NumberIn(dictionary, "Height", "H", 0);

        /// <summary>A picture is a file of its own, or the plain rows of its pixels.</summary>
        private List<Picture> ReadPicture(int start, string dictionary, (int, int)? source)
        {
            const int maxLength = 64 * 1024 * 1024;
            var (width, height) = (NumberIn(dictionary, "Width", "W", 0), NumberIn(dictionary, "Height", "H", 0));
            budget.PictureProblems |= width == 0 && SizeElsewhere().IsMatch(dictionary) ? PictureProblem.Kind : PictureProblem.None;
            if (width < 21 || height < 21 || IsTooLarge(width, height) || _pictureWorkLeft <= 0 || !budget.TakePicture((long)width * height))
            {
                return [];
            }

            // The rows of a picture are longer than anything else in the file, and there is an allowance for them
            var (work, unreadable) = (_workLeft, _isUnreadable);
            _workLeft = Math.Min(maxLength, _pictureWorkLeft);
            _pictureWorkLeft -= _workLeft;
            var data = Decode(start, dictionary, source, (int)Math.Min(maxLength, ((long)width * height * 4) + height + 1), out var isKnown, isPicture: true);
            _pictureWorkLeft += Math.Max(0, _workLeft) - data.Length;
            (_workLeft, _isUnreadable) = (work, unreadable);
            if (data.AsSpan().StartsWith((ReadOnlySpan<byte>)[0xFF, 0xD8]))
            {
                return Picture.Read(data, budget.TakePicture, out _);
            }

            if (data.Length == 0 && !isKnown)
            {
                return Unclear(width, height);
            }

            return FromRows(data, dictionary, width, height, budget) ?? Unclear(width, height);
        }

        private bool IsTooLarge(int width, int height)
        {
            var isTooLarge = (long)width * height > Picture.MaxPixels;
            budget.PictureProblems |= isTooLarge ? PictureProblem.Size : PictureProblem.None;
            return isTooLarge;
        }

        /// <summary>A code is about as wide as it is high. A page that was scanned is not, and nobody expects one in every photo.</summary>
        private List<Picture> Unclear(int width, int height)
        {
            const int largest = 3000;
            budget.PictureProblems |= width * 3 >= height * 2 && height * 3 >= width * 2 && Math.Max(width, height) <= largest ? PictureProblem.Kind : PictureProblem.None;
            return [];
        }

        /// <summary>Makes a picture of the plain rows of its pixels, or of what a fax machine makes of them. Returns null when that is not possible.</summary>
        private static List<Picture>? FromRows(byte[] data, string dictionary, int width, int height, AnalysisBudget budget)
        {
            if (FaxFilter().IsMatch(dictionary))
            {
                return FaxPicture.Read(data, width, height, _ => !budget.IsOutOfTime) is { } fax && GroupFour().IsMatch(dictionary) ? [fax] : null;
            }

            var depth = ImageMask().IsMatch(dictionary) ? 1 : NumberIn(dictionary, "BitsPerComponent", "BPC", 1);
            var hasFilters = Predictor().Match(dictionary) is { Success: true } predictor && !predictor.Value.EndsWith(" 2", StringComparison.Ordinal);
            var rowLength = data.Length / height - (hasFilters ? 1 : 0);

            // The kinds of colors can be named anywhere in the file, but the length of a row tells how many there are
            var channels = depth is 1 or 2 or 4 or 8 or 16 ? (int)Math.Min(4, rowLength * 8L / ((long)width * depth)) : 0;
            if (channels == 0 || Picture.Blank(width, height, _ => true) is not { } picture)
            {
                return null;
            }

            if (hasFilters)
            {
                try
                {
                    var rows = new byte[(long)rowLength * height];
                    foreach (var (row, y) in Picture.Unfilter(new MemoryStream(data), rowLength, height, 8, Math.Max(1, channels * depth / 8)))
                    {
                        row.CopyTo(rows, y * rowLength);
                    }

                    data = rows;
                }
                catch (IOException)
                {
                    return null;
                }
            }

            // Numbers of colors can be in any order. Without their list, two of them are still two different shades.
            var isIndexed = channels == 1 && depth <= 8 && dictionary.Contains("/Indexed", StringComparison.Ordinal);
            var palette = isIndexed && Palette().Match(dictionary) is { Success: true } list ? DecodeHex(Encoding.Latin1.GetBytes(list.Groups[2].Value)) : [];
            var isGray = isIndexed && dictionary.Contains("/DeviceGray", StringComparison.Ordinal);
            for (var y = 0; y < height; y++)
            {
                var row = data.AsSpan(y * rowLength, rowLength);
                for (var x = 0; x < width; x++)
                {
                    var at = x * channels * depth / 8;
                    var size = depth / 8;
                    var value = depth < 8 ? Picture.Bits(row, x * channels, depth) : row[at];
                    picture.Gray[(y * width) + x] = palette.Length > 0 ? isGray ? palette[Math.Min(value, palette.Length - 1)] : Picture.FromPalette(palette, value, 3, isBlueFirst: false)
                        : depth < 8 ? (byte)(value * 255 / ((1 << depth) - 1))
                        : channels < 3 ? (byte)value
                        : channels == 3 ? Picture.Lightness(value, row[at + size], row[at + (2 * size)])
                        // Ink instead of light
                        : (byte)Math.Max(0, 255 - Picture.Lightness(value, row[at + size], row[at + (2 * size)]) - row[at + (3 * size)]);
                }
            }

            return isIndexed && palette.Length == 0 && picture.Gray.Distinct().Skip(2).Any() ? null : [picture];
        }

        /// <summary>A code can be drawn on the page as well, all at once or in several parts.</summary>
        private void ReadDrawing(byte[] page)
        {
            const int maxParts = 1024 * 1024;
            var pageText = Encoding.Latin1.GetString(page);
            var (shapes, vectorOps) = CountDrawingOperators(page);
            if (vectorOps > 0)
            {
                _hasVectorDrawing = true;
            }

            if (shapes >= PdfDrawing.MinShapes && ++_drawings <= MaxDrawings)
            {
                AddCodes(PdfDrawing.Draw(pageText, budget));
            }
            else if (shapes >= PdfDrawing.MinShapes)
            {
                budget.PictureProblems |= PictureProblem.Size;
            }

            if (shapes > 0 && _parts.Length + page.Length < maxParts)
            {
                _parts.Append(pageText).Append('\n');
            }

            // A program can name a font and never write anything with it
            _hasText |= ShownText().IsMatch(pageText);
            if (page.AsSpan().IndexOf("BI"u8) >= 0 && page.AsSpan().IndexOf("ID"u8) >= 0)
            {
                AddCodes(ReadInlinePictures(page));
            }
        }

        private static bool IsPdfDelimiter(byte b) =>
            b is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n' or (byte)'\f' or 0
                or (byte)'(' or (byte)')' or (byte)'<' or (byte)'>' or (byte)'[' or (byte)']' or (byte)'{' or (byte)'}' or (byte)'/' or (byte)'%';

        private static (int Shapes, int VectorOps) CountDrawingOperators(ReadOnlySpan<byte> page)
        {
            var shapes = 0;
            var vectorOps = 0;
            var inLiteral = 0;
            for (var i = 0; i < page.Length; i++)
            {
                var b = page[i];
                if (inLiteral > 0)
                {
                    if (b == (byte)'\\' && i + 1 < page.Length)
                    {
                        i++;
                    }
                    else if (b == (byte)'(')
                    {
                        inLiteral++;
                    }
                    else if (b == (byte)')')
                    {
                        inLiteral--;
                    }

                    continue;
                }

                if (b == (byte)'(')
                {
                    inLiteral = 1;
                    continue;
                }

                if (b == (byte)'%')
                {
                    while (i < page.Length && page[i] is not ((byte)'\n' or (byte)'\r'))
                    {
                        i++;
                    }

                    continue;
                }

                if (!IsPdfDelimiter(b))
                {
                    var start = i;
                    while (i < page.Length && !IsPdfDelimiter(page[i]))
                    {
                        i++;
                    }

                    var len = i - start;
                    var precededByBoundary = start == 0 || IsPdfDelimiter(page[start - 1]);
                    if (precededByBoundary)
                    {
                        if (len == 2 && page[start] == (byte)'r' && page[start + 1] == (byte)'e')
                        {
                            shapes++;
                            vectorOps++;
                        }
                        else if (len == 1 && page[start] == (byte)'l')
                        {
                            shapes++;
                            vectorOps++;
                        }
                        else if (len == 1 && page[start] is (byte)'c' or (byte)'v' or (byte)'y')
                        {
                            vectorOps++;
                        }
                    }

                    i--;
                }
            }

            return (shapes, vectorOps);
        }

        private void AddCodes(IEnumerable<Picture> pictures) =>
            _codes.AddRange(StaticArtifactAnalyzer.ReadCodes(pictures, budget).Except(_codes, StringComparer.Ordinal).ToList());

        /// <summary>A page can have a small picture between its commands.</summary>
        private IEnumerable<Picture> ReadInlinePictures(byte[] page)
        {
            // A page that was scanned can have each of its letters as a picture
            const int maxPictures = 5000;
            var count = 0;
            var isLast = false;
            var text = Encoding.Latin1.GetString(page);
            foreach (Match start in InlinePicture().Matches(text))
            {
                var dictionary = DecodeNames(start.Groups[1].Value);
                var (width, height) = (NumberIn(dictionary, "Width", "W", 0), NumberIn(dictionary, "Height", "H", 0));
                if (width < 21 || height < 21 || IsTooLarge(width, height))
                {
                    continue;
                }

                if (++count > maxPictures || !budget.TakeDrawing((long)width * height))
                {
                    budget.PictureProblems |= PictureProblem.Size;
                    yield break;
                }

                var from = start.Index + start.Length;
                var end = isLast ? Match.Empty : InlineEnd().Match(text, from);
                isLast = !end.Success;

                // Several can name the same end, and none needs more than a few bytes for each of its pixels
                const int spare = 64 * 1024;
                var data = new ArraySegment<byte>(page, from, (int)Math.Min((end.Success ? end.Index : page.Length) - from, (4L * width * height) + spare));
                var isKnown = true;
                foreach (var filter in FilterName().Matches(dictionary).Select(m => m.Groups[1].Value))
                {
                    switch (filter)
                    {
                        case "FlateDecode" or "Fl":
                            data = Inflate(data, (int)Math.Min(MaxTotalBytes, ((long)width * height * 4) + height + 1), out _);
                            break;
                        case "ASCIIHexDecode" or "AHx":
                            data = DecodeHex(data);
                            break;
                        case "ASCII85Decode" or "A85":
                            data = DecodeAscii85(data);
                            break;
                        case "RunLengthDecode" or "RL":
                            data = DecodeRunLength(data, MaxTotalBytes);
                            break;
                        case not ("DCTDecode" or "DCT" or "CCITTFaxDecode" or "CCF"):
                            isKnown = false;
                            break;
                    }
                }

                foreach (var picture in !isKnown ? Unclear(width, height)
                    : data.AsSpan().StartsWith((ReadOnlySpan<byte>)[0xFF, 0xD8]) ? Picture.Read([.. data], budget.TakePicture, out _)
                    : FromRows([.. data], dictionary, width, height, budget) ?? Unclear(width, height))
                {
                    yield return picture;
                }
            }
        }

        /// <summary>
        /// True unless everything was decrypted. Readers go by the last settings, or by those that a table points to, so
        /// with two of them there is no telling which ones count.
        /// </summary>
        private bool IsLocked(string text)
        {
            var entries = Encryption().Matches(text);
            return entries.Count > 0 && (_decryption is null || _settings != 1 || entries.Any(e => e.Value != _decryption.Reference));
        }

        /// <summary>Finds the data of the next stream, and the dictionary in front of it with its names decoded.</summary>
        private (int Start, string Dictionary) NextStream(int position)
        {
            for (var from = position; ;)
            {
                var found = file.AsSpan(from).IndexOf("stream"u8);
                if (found < 0)
                {
                    return (-1, string.Empty);
                }

                var keyword = from + found;
                var start = keyword + "stream"u8.Length;
                from = start;
                while (start < file.Length && file[start] is (byte)' ' or (byte)'\t')
                {
                    start++;
                }

                if (start >= file.Length || file[start] is not ((byte)'\r' or (byte)'\n') || file.AsSpan(0, keyword).EndsWith("end"u8))
                {
                    continue;
                }

                // Everything since the object began. Comments and unknown keys are allowed almost anywhere in it.
                var before = file.AsSpan(position, keyword - position);
                before = before[Math.Max(0, before.Length - MaxDictionaryLength)..];
                _workLeft -= before.Length;
                if (_workLeft < 0)
                {
                    _isUnreadable = true;
                    return (-1, string.Empty);
                }

                var nearby = before.IndexOf("<<"u8) < 0 ? string.Empty : Encoding.Latin1.GetString(before);
                var objectStart = FindObjectStart(nearby);
                var dictionary = DecodeNames(WithoutComments(nearby[objectStart..]));
                _streamNumber = objectStart > 0 ? ReadObjectNumber(before[..objectStart])?.Item1 : null;
                if (!dictionary.Contains("<<", StringComparison.Ordinal))
                {
                    if (++_rejectedStreams > MaxStreams)
                    {
                        _isUnreadable = true;
                        return (-1, string.Empty);
                    }

                    continue;
                }

                start += file[start] == '\r' && start + 1 < file.Length && file[start + 1] == '\n' ? 2 : 1;
                return (start, dictionary);
            }
        }

        /// <summary>Finds the last "1 0 obj". A key in a dictionary can also be called obj.</summary>
        private static int FindObjectStart(string text)
        {
            for (var at = text.LastIndexOf("obj", StringComparison.Ordinal); at > 0; at = text.LastIndexOf("obj", at - 1, StringComparison.Ordinal))
            {
                var number = at - 1;
                while (number > 0 && char.IsWhiteSpace(text[number]))
                {
                    number--;
                }

                if (number < at - 1 && char.IsAsciiDigit(text[number]))
                {
                    return at;
                }
            }

            return 0;
        }

        private static bool IsMedia(string dictionary) => MediaStream().IsMatch(dictionary);

        private void ReadStream(int start, string dictionary, (int, int)? source, int? number)
        {
            var isObjectStream = dictionary.Contains("/ObjStm", StringComparison.Ordinal);
            var isComplete = false;
            byte[] decoded = _outputLeft > 0 && _workLeft > 0 && !budget.IsOutOfTime
                ? Decode(start, dictionary, source, Math.Min(_outputLeft, MaxStreamBytes), out isComplete)
                : [];
            _isUnreadable |= !isComplete;
            if (!isObjectStream && !budget.IsOutOfTime)
            {
                _shown.Add(decoded, number, dictionary);
                ReadDrawing(decoded);
            }

            if (isObjectStream)
            {
                var before = _text.Length;
                AppendObjects(decoded, isInFile: false);
                _packed.Add((before, _text.Length));
                _shown.AddObjects(decoded, number, dictionary);
            }
            else if (Encoding.Latin1.GetString(decoded) is var script && !script.Contains("begincmap", StringComparison.Ordinal) && LooksLikeText(decoded) &&
                     ScriptHints.Any(hint => script.Contains(hint, StringComparison.Ordinal)))
            {
                _outputLeft -= decoded.Length;

                // A page has addresses in it, too, but nothing of a script
                var isPage = PdfShownText.ShowsText(decoded) && !ScriptHints.Any(hint => hint != "://" && script.Contains(hint, StringComparison.Ordinal));
                (isPage ? _pages : _scripts).Append(script).Append('\n');
            }
        }

        private static bool LooksLikeText(ReadOnlySpan<byte> data)
        {
            var strange = 0;
            foreach (var value in data)
            {
                strange += value < 0x20 && value is not ((byte)'\r' or (byte)'\n' or (byte)'\t') ? 1 : 0;
            }

            return strange <= data.Length / 50;
        }

        /// <summary>
        /// Undoes the filters. Compressed data runs to wherever the compression ends, not to the word "endstream", which
        /// an attacker can place inside it.
        /// </summary>
        /// <param name="isPicture">Stops in front of a filter that is the format of a picture.</param>
        private byte[] Decode(int start, string dictionary, (int, int)? source, int limit, out bool isComplete, bool isPicture = false)
        {
            var data = new ArraySegment<byte>(file, start, file.Length - start);
            var declared = FilterEntry().Match(dictionary);
            var filters = declared.Success ? FilterName().Matches(declared.Value).Select(m => m.Groups[1].Value).ToList() : [];

            // A stream can be left out of the encryption, as the description of a file often is
            var isLeftOut = _decryption is { HasPlainMetadata: true } && MetadataStream().IsMatch(dictionary);
            if (filters is ["Crypt", ..] && CryptFilterName().Matches(dictionary).All(m => m.Groups[1].Value == "Identity"))
            {
                isLeftOut = true;
                filters.RemoveAt(0);
            }

            var isDecrypted = _decryption is not null && !isLeftOut;
            if (isDecrypted)
            {
                var encrypted = UpToEnd(data);
                _workLeft -= encrypted.Count;
                if (source is null || _workLeft < 0 || _decryption!.Decrypt(encrypted, source.Value, isString: false) is not { } plain)
                {
                    isComplete = false;
                    return [];
                }

                data = plain;
            }

            if (filters.Count == 0)
            {
                var plain = isDecrypted ? data : UpToEnd(data);

                // The filter can be named somewhere else in the file
                if (!isLeftOut && dictionary.Contains("/Filter", StringComparison.Ordinal) || (plain.Count > 1 && plain[0] == 0x78 && (plain[0] << 8 | plain[1]) % 31 == 0))
                {
                    return Inflate(data, limit, out isComplete);
                }

                // Not every reader agrees about what is left out, and to the others this is encrypted
                isComplete = plain.Count <= limit && (!isLeftOut || LooksLikeText(plain));
                return plain[..Math.Min(plain.Count, limit)].ToArray();
            }

            // The parameters can be somewhere else in the file, and change what comes out
            var isUnclear = ParametersElsewhere().IsMatch(dictionary);
            isComplete = true;
            foreach (var filter in filters)
            {
                switch (filter)
                {
                    case "DCTDecode" or "DCT" or "CCITTFaxDecode" or "CCF" when isPicture:
                        return [.. data];
                    case "RunLengthDecode" or "RL":
                        data = DecodeRunLength(isDecrypted ? data : UpToEnd(data), limit);
                        break;
                    case "FlateDecode" or "Fl" when isPicture || !Predictor().IsMatch(dictionary):
                        data = Inflate(data, limit, out isComplete);
                        break;
                    case "ASCIIHexDecode" or "AHx":
                        data = DecodeHex(isDecrypted ? data : UpToEnd(data));
                        break;
                    case "ASCII85Decode" or "A85":
                        data = DecodeAscii85(isDecrypted ? data : UpToEnd(data));
                        break;
                    default:
                        isComplete = false;
                        return [];
                }

                _workLeft -= data.Count;
                if (_workLeft < 0 || !isComplete)
                {
                    isComplete = false;
                    break;
                }
            }

            isComplete &= !isUnclear;
            return data[..Math.Min(data.Count, limit)].ToArray();
        }

        private byte[] Inflate(ArraySegment<byte> data, int limit, out bool isComplete)
        {
            var output = new MemoryStream();
            using var source = new MemoryStream(data.Array!, data.Offset, Math.Min(data.Count, Math.Max(0, _workLeft)), writable: false);
            isComplete = false;
            try
            {
                using var inflater = new ZLibStream(source, CompressionMode.Decompress, leaveOpen: true);
                var buffer = new byte[16 * 1024];
                int read;
                while ((read = inflater.Read(buffer, 0, (int)Math.Min(buffer.Length, limit - output.Length))) > 0)
                {
                    output.Write(buffer, 0, read);
                }

                isComplete = output.Length < limit;
            }
            catch (Exception ex) when (ex is InvalidDataException or IOException)
            {
                // Damaged or encrypted. A reader shows what came before, so that still counts.
            }

            // Compressed data can go on for megabytes without producing any output
            _workLeft -= (int)source.Position;
            return output.ToArray();
        }

        /// <summary>Copies PDF syntax with names and strings decoded. Everything else stays as it is.</summary>
        /// <param name="isInFile">False for objects from a stream, which are encrypted only as a part of it.</param>
        private void AppendObjects(ReadOnlySpan<byte> source, bool isInFile)
        {
            var name = string.Empty;
            source = source[..Math.Min(source.Length, Math.Max(0, _outputLeft))];
            _outputLeft -= source.Length;
            for (var i = 0; i < source.Length;)
            {
                var current = (char)source[i];
                if (current == '%')
                {
                    // A comment. A parenthesis in it does not begin a string, and it does not separate what belongs together.
                    var end = source[i..].IndexOfAny((byte)'\r', (byte)'\n');
                    var comment = end < 0 ? source[i..] : source.Slice(i, end);
                    _comments.Append(Encoding.Latin1.GetString(comment)).Append('\n');
                    _text.Append(' ');
                    i += Math.Max(1, comment.Length);
                    continue;
                }

                if (current == '(' && _unfinishedStrings < MaxUnfinishedStrings)
                {
                    var value = new List<byte>();
                    var end = ReadString(source, i + 1, value);
                    if (end < 0)
                    {
                        // Not a string after all, or one that never ends: go on right behind the parenthesis, so it cannot hide the rest
                        _unfinishedStrings++;
                        _text.Append('(');
                        i++;
                        continue;
                    }

                    AppendLine(_text, isInFile ? DecryptString([.. value], name) : [.. value]);
                    i = end;
                }
                else if (current == '<' && i + 1 < source.Length && source[i + 1] != '<' && _unfinishedStrings < MaxUnfinishedStrings)
                {
                    var end = source.Slice(i, Math.Min(MaxStringLength, source.Length - i)).IndexOf((byte)'>');
                    if (end < 0)
                    {
                        _unfinishedStrings++;
                        i++;
                        continue;
                    }

                    var value = DecodeHex(source.Slice(i + 1, end));
                    AppendLine(_text, isInFile ? DecryptString(value, name) : value);
                    i += end + 1;
                }
                else if (current == '<')
                {
                    _text.Append("<<");
                    i += i + 1 < source.Length && source[i + 1] == '<' ? 2 : 1;
                }
                else if (current == '/')
                {
                    var end = i + 1;
                    while (end < source.Length && !" \t\r\n\0\f()<>[]{}/%"u8.Contains(source[end]))
                    {
                        end++;
                    }

                    name = DecodeNames(Encoding.Latin1.GetString(source[i..end]));
                    _hasFont |= name == "/Font";
                    _text.Append(name);
                    i = end;
                }
                else
                {
                    if (isInFile && current == 'o' && _decryption is not null && source[i..].StartsWith("obj"u8))
                    {
                        // Without its number, nothing in it can be decrypted
                        _object = ReadObjectNumber(source[..i]);
                        _isUnreadable |= _object is null && !source[..i].EndsWith("end"u8);
                        _settings += _object?.Number == _decryption.ObjectNumber ? 1 : 0;
                    }

                    _text.Append(current);
                    i++;
                }
            }

            _text.Append('\n');
        }

        /// <summary>The ID of the file and the settings of the encryption are never encrypted, and neither are signatures.</summary>
        private byte[] DecryptString(byte[] value, string name)
        {
            if (_decryption is null || _object is null || _object.Value.Number == _decryption.ObjectNumber || name == "/ID")
            {
                return value;
            }

            _workLeft -= StringWork;
            var plain = _workLeft < 0 ? null : _decryption.Decrypt(value, _object.Value, isString: true);

            // Not every cipher notices a wrong key, but an address or a script in control characters is none
            _isUnreadable |= plain is null ? name != "/Contents" : name is "/URI" or "/JS" or "/F" && plain is not ([0xFE, 0xFF, ..] or [0xFF, 0xFE, ..]) && !LooksLikeText(plain);
            return plain ?? value;
        }

        /// <summary>Reads the numbers in front of "obj". Returns null behind the end of an object.</summary>
        private static (int, int)? ReadObjectNumber(ReadOnlySpan<byte> before)
        {
            var words = Encoding.Latin1.GetString(before[Math.Max(0, before.Length - 40)..]).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            return words.Length >= 2 && int.TryParse(words[^1], NumberStyles.None, CultureInfo.InvariantCulture, out var generation) &&
                   int.TryParse(words[^2][(words[^2].AsSpan().LastIndexOfAnyExceptInRange('0', '9') + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var number) ? (number, generation) : null;
        }
    }

    /// <summary>Reads what is behind an opening parenthesis. Returns where the string ends, or -1 when it does not.</summary>
    internal static int ReadString(ReadOnlySpan<byte> source, int start, List<byte> bytes)
    {
        var depth = 1;
        for (var i = start; i < source.Length && bytes.Count < MaxStringLength; i++)
        {
            var value = source[i];
            if (value == ')' && --depth == 0)
            {
                return i + 1;
            }

            if (value == '(')
            {
                depth++;
            }

            if (value != '\\')
            {
                bytes.Add(value);
                continue;
            }

            if (++i >= source.Length)
            {
                break;
            }

            switch (source[i])
            {
                case (byte)'n':
                    bytes.Add((byte)'\n');
                    break;
                case (byte)'r':
                    bytes.Add((byte)'\r');
                    break;
                case (byte)'t':
                    bytes.Add((byte)'\t');
                    break;
                case (byte)'b':
                    bytes.Add((byte)'\b');
                    break;
                case (byte)'f':
                    bytes.Add((byte)'\f');
                    break;
                case (byte)'\r':
                    // A backslash at the end of a line joins it with the next one
                    i += i + 1 < source.Length && source[i + 1] == '\n' ? 1 : 0;
                    break;
                case (byte)'\n':
                    break;
                case >= (byte)'0' and <= (byte)'7':
                    var code = 0;
                    var digits = 0;
                    for (; digits < 3 && i + digits < source.Length && source[i + digits] is >= (byte)'0' and <= (byte)'7'; digits++)
                    {
                        code = code * 8 + source[i + digits] - '0';
                    }

                    bytes.Add((byte)code);
                    i += digits - 1;
                    break;
                default:
                    bytes.Add(source[i]);
                    break;
            }
        }

        return -1;
    }

    private static ArraySegment<byte> UpToEnd(ArraySegment<byte> data)
    {
        var end = data.AsSpan().IndexOf("endstream"u8);
        return end < 0 ? data : data[..end];
    }

    internal static byte[] DecodeHex(ReadOnlySpan<byte> data)
    {
        var output = new List<byte>();
        var high = -1;
        foreach (var value in data)
        {
            if (value == '>')
            {
                break;
            }

            if (!char.IsAsciiHexDigit((char)value))
            {
                continue;
            }

            var digit = Convert.ToInt32(((char)value).ToString(), 16);
            if (high < 0)
            {
                high = digit;
            }
            else
            {
                output.Add((byte)(high << 4 | digit));
                high = -1;
            }
        }

        if (high >= 0)
        {
            output.Add((byte)(high << 4));
        }

        return [.. output];
    }

    /// <summary>A number says whether the next bytes are as they are or one of them many times.</summary>
    private static byte[] DecodeRunLength(ReadOnlySpan<byte> data, int limit)
    {
        const int end = 128;
        var output = new MemoryStream();
        for (var at = 0; at < data.Length && data[at] != end && output.Length < limit;)
        {
            var length = data[at++];
            if (length < end)
            {
                var part = data.Slice(at, Math.Min(length + 1, data.Length - at));
                output.Write(part);
                at += part.Length;
            }
            else if (at < data.Length)
            {
                for (var i = 0; i < 257 - length; i++)
                {
                    output.WriteByte(data[at]);
                }

                at++;
            }
        }

        return output.ToArray();
    }

    private static byte[] DecodeAscii85(ReadOnlySpan<byte> data)
    {
        var output = new List<byte>();
        uint group = 0;
        var count = 0;
        foreach (var value in data)
        {
            if (value == '~')
            {
                break;
            }

            if (value == 'z' && count == 0)
            {
                output.AddRange([0, 0, 0, 0]);
            }
            else if (value is >= (byte)'!' and <= (byte)'u')
            {
                group = unchecked(group * 85 + (uint)(value - '!'));
                if (++count == 5)
                {
                    output.AddRange([(byte)(group >> 24), (byte)(group >> 16), (byte)(group >> 8), (byte)group]);
                    (group, count) = (0, 0);
                }
            }
        }

        if (count > 1)
        {
            for (var i = count; i < 5; i++)
            {
                group = unchecked(group * 85 + 84);
            }

            for (var i = 0; i < count - 1; i++)
            {
                output.Add((byte)(group >> (24 - 8 * i)));
            }
        }

        return [.. output];
    }

    private static void AppendLine(StringBuilder text, ReadOnlySpan<byte> value)
    {
        var decoded = value is [0xFE, 0xFF, ..] ? Encoding.BigEndianUnicode.GetString(value[2..])
            : value is [0xEF, 0xBB, 0xBF, ..] ? Encoding.UTF8.GetString(value[3..])
            : Encoding.Latin1.GetString(value);
        text.Append("(\n").Append(string.Concat(decoded.Select(ch => char.IsControl(ch) ? ' ' : ch))).Append("\n)");
    }

    /// <summary>A comment is allowed between any two words, also between a key and its value.</summary>
    internal static string WithoutComments(string dictionary)
    {
        if (!dictionary.Contains('%'))
        {
            return dictionary;
        }

        var text = new StringBuilder(dictionary.Length);
        var depth = 0;
        for (var i = 0; i < dictionary.Length; i++)
        {
            var current = dictionary[i];
            if (current == '%' && depth == 0)
            {
                var end = dictionary.AsSpan(i).IndexOfAny('\r', '\n');
                text.Append(' ');
                i = end < 0 ? dictionary.Length : i + end;
                continue;
            }

            depth = Math.Max(0, depth + (current == '(' ? 1 : current == ')' ? -1 : 0));
            text.Append(current);
            if (current == '\\' && i + 1 < dictionary.Length)
            {
                text.Append(dictionary[++i]);
            }
        }

        return text.ToString();
    }

    /// <summary>A sign that would end the name stays as it is written, because a bracket in a name does not begin anything.</summary>
    internal static string DecodeNames(string value) => !value.Contains('#')
        ? value
        : EscapedNameCharacter().Replace(value, m => (char)int.Parse(m.Groups[1].ValueSpan, NumberStyles.HexNumber, CultureInfo.InvariantCulture) is var sign && EndsOfName.Contains(sign) ? m.Value.ToUpperInvariant() : sign.ToString());

    internal static readonly SearchValues<char> EndsOfName = SearchValues.Create(" \t\r\n\0\f()<>[]{}/%");

    [GeneratedRegex("#([0-9A-Fa-f]{2})", RegexOptions.CultureInvariant)]
    private static partial Regex EscapedNameCharacter();

    [GeneratedRegex(@"/(FlateDecode|Fl|ASCIIHexDecode|AHx|ASCII85Decode|A85|LZWDecode|LZW|RunLengthDecode|RL|Crypt|DCTDecode|DCT|CCITTFaxDecode|CCF|JBIG2Decode|JPXDecode)\b", RegexOptions.CultureInvariant)]
    private static partial Regex FilterName();

    /// <summary>One name or a list of them. Anything else, such as a reference, does not say what the filter is.</summary>
    [GeneratedRegex(@"/Filter\s*(?:/\w+|\[[^\]]{0,500}\])", RegexOptions.CultureInvariant)]
    private static partial Regex FilterEntry();

    [GeneratedRegex(@"/Subtype\s*/Image\b|/Image\b|/Length1\b|/Type\s*/XRef\b|/Subtype\s*/(?:Type1C|CIDFontType0C|OpenType)\b", RegexOptions.CultureInvariant)]
    private static partial Regex MediaStream();

    [GeneratedRegex(@"/Subtype\s*/Image\b", RegexOptions.CultureInvariant)]
    private static partial Regex PictureStream();

    [GeneratedRegex(@"/(?<name>Width|Height|BitsPerComponent|W|H|BPC)\s*(?<value>\d{1,6})\b(?!\s+\d+\s+R)", RegexOptions.CultureInvariant)]
    private static partial Regex PictureNumber();

    [GeneratedRegex(@"[)>\]]\s*(?:Tj|TJ|'|"")", RegexOptions.CultureInvariant)]
    private static partial Regex ShownText();

    [GeneratedRegex(@"/Width\s+\d{1,9}\s+\d{1,5}\s+R\b", RegexOptions.CultureInvariant)]
    private static partial Regex SizeElsewhere();

    [GeneratedRegex(@"/CC(?:ITTFaxDecode|F)\b", RegexOptions.CultureInvariant)]
    private static partial Regex FaxFilter();

    /// <summary>The other two ways of fax machines are not used in documents any more.</summary>
    [GeneratedRegex(@"/K\s*-", RegexOptions.CultureInvariant)]
    private static partial Regex GroupFour();

    [GeneratedRegex(@"/(?:ImageMask|IM)\s+true\b", RegexOptions.CultureInvariant)]
    private static partial Regex ImageMask();

    [GeneratedRegex(@"/(?:Indexed|I)\s*/(\w{1,12})\s+\d{1,3}\s*<([0-9A-Fa-f\s]{2,3000})>", RegexOptions.CultureInvariant)]
    private static partial Regex Palette();

    [GeneratedRegex(@"\bBI\s([^\0]{4,600}?)\sID\s", RegexOptions.CultureInvariant)]
    private static partial Regex InlinePicture();

    [GeneratedRegex(@"\sEI\b", RegexOptions.CultureInvariant)]
    private static partial Regex InlineEnd();

    [GeneratedRegex(@"/Encrypt\s*(?:\d+\s+\d+\s+R|<<)", RegexOptions.CultureInvariant)]
    private static partial Regex Encryption();

    [GeneratedRegex(@"/Encrypt\s*(\d{1,9})\s+(\d{1,5})\s+R", RegexOptions.CultureInvariant)]
    internal static partial Regex EncryptionEntry();

    [GeneratedRegex(@"/Type\s*/Metadata\b", RegexOptions.CultureInvariant)]
    private static partial Regex MetadataStream();

    [GeneratedRegex(@"/Name\s*/(\w+)", RegexOptions.CultureInvariant)]
    private static partial Regex CryptFilterName();

    [GeneratedRegex(@"/(?:DecodeParms|DP)(?>\s*)(?:\[(?>\s*))?(?>(?:null\s+)*)\d+\s+\d+\s+R", RegexOptions.CultureInvariant)]
    private static partial Regex ParametersElsewhere();

    [GeneratedRegex(@"/Predictor\s+(?:[2-9]|1\d)", RegexOptions.CultureInvariant)]
    private static partial Regex Predictor();
}
