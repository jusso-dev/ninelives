using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>What a spreadsheet opens, and not what is written in the file.</summary>
public sealed class SpreadsheetFormulaTests
{
    private const string Address = "https://sign-in.example/a";

    [Theory]
    [InlineData("HYPERLINK(\"https://sign-in.example/a\",\"Open\")")]
    [InlineData("HYPERLINK(\"https://sign-\" & \"in.example/a\";\"Open\")")]
    [InlineData("HYPERLINK(\"https://sign-\"&T(\"in.example/a\"),\"Open\")")]
    [InlineData("HYPERLINK((\"https://sign-\")&(\"in.example/a\"),\"Open\")")]
    [InlineData("HYPERLINK(CONCATENATE(\"https://\",CONCATENATE(\"sign-\",\"in.example\"),\"/a\"),\"Open\")")]
    [InlineData("HYPERLINK(_xlfn.CONCAT(\"https://sign-in\",\".example/a\",A1),\"Open\")")]
    [InlineData("IF(A1>1,HYPERLINK(\"https://sign-in\"&\".example/a\"),\"\")")]
    [InlineData("HYPERLINK(_xlfn.TEXTJOIN(\"\",TRUE,\"https://sign-in\",\".example/a\"),\"Open\")")]
    [InlineData("HYPERLINK(_xlfn.TEXTJOIN(\"-\",TRUE,\"https://sign\",\"in.example/a\"),\"Open\")")]
    [InlineData("HYPERLINK(LOWER(\"https://sign-in\")&\".example/a\",\"Open\")")]
    [InlineData("HYPERLINK(SUBSTITUTE(\"https://signX.example/a\",\"X\",\"-in\"),\"Open\")")]
    [InlineData("HYPERLINK(CHAR(104)&\"ttps://sign-in.example/a\",\"Open\")")]
    [InlineData("0+HYPERLINK(\"https://sign-in\"&\".example/a\")")]
    [InlineData("'a\"b'!A1&\"https://sign-in\"&\".example/a\"")]
    [InlineData("HYPERLINK(\"https://sign-in\"&\".example/a")]
    [InlineData("))\"https://sign-in\"&\".example/a\"((")]
    public void TextsInAFormula_AreOneAddress(string formula)
    {
        var (text, hidesSite) = SpreadsheetFormula.Read(formula);

        Assert.Contains(Address, text.Split('\n'));
        Assert.False(hidesSite);
    }

    /// <summary>A site can end with a dot or a colon, and a function can change what is behind it.</summary>
    [Theory]
    [InlineData("HYPERLINK(\"https://sign-in.example.\",\"Open\")", "https://sign-in.example.")]
    [InlineData("HYPERLINK(IF(A1,\"https://sign-in.example:\"),\"Open\")", "https://sign-in.example:")]
    [InlineData("HYPERLINK(\"https://sign-in.example\",\"Open\")&\" now\"", "https://sign-in.example")]
    [InlineData("HYPERLINK(SUBSTITUTE(\"https://maps.example/search/\"&A2,\" \",\"+\"),\"Map\")", "https://maps.example/search/")]
    [InlineData("HYPERLINK(SUBSTITUTE(\"https://shop.example/item?q=X\",\"X\",A2),\"Open\")", "https://shop.example/item?q=X")]
    [InlineData("HYPERLINK(IF(B1=\"prod\",\"https://prod.example\",\"https://test.example\")&\"/item/\"&A2,\"Open\")", "https://test.example")]
    [InlineData("HYPERLINK(\"\u0001https://sign-in.example/a\")", "https://sign-in.example/a")]
    public void AddressThatIsKnown_IsNamedWithoutAGap(string formula, string address)
    {
        var (text, hidesSite) = SpreadsheetFormula.Read(formula);

        Assert.Contains(address, text.Split('\n'));
        Assert.False(hidesSite);
    }

    /// <summary>Each of these functions can make a text many times longer, and they can be in each other.</summary>
    [Fact]
    public void FunctionsThatMultiplyATextAgainAndAgain_HaveAnEnd()
    {
        var many = $"\"{new string('a', 200)}\"";
        var formula = many;
        var joined = many;
        for (var i = 0; i < 20; i++)
        {
            formula = $"SUBSTITUTE({formula},\"a\",{many})";
            joined = $"TEXTJOIN({joined},TRUE,{string.Join(',', Enumerable.Repeat("\"b\"", 50))})";
        }

        var before = GC.GetAllocatedBytesForCurrentThread();
        SpreadsheetFormula.Read(formula);
        SpreadsheetFormula.Read(joined);
        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 20_000_000);
    }

    /// <summary>Two texts in different places are two, and what is not in quotation marks stays as it is.</summary>
    [Fact]
    public void OtherPartsOfAFormula_AreNotPutTogether()
    {
        Assert.Equal(["https://a.example", "b"], SpreadsheetFormula.Read("HYPERLINK(\"https://a.example\",\"b\")").Text.Split('\n').Where(line => line is "https://a.example" or "b"));
        Assert.Contains("'https://a.example/b.ods'#$One.A1", SpreadsheetFormula.Read("['https://a.example/b.ods'#$One.A1]&\"x\"").Text, StringComparison.Ordinal);
        Assert.Contains("say \"hi\"", SpreadsheetFormula.Read("\"say \"\"hi\"\"\"").Text, StringComparison.Ordinal);
    }

    /// <summary>Lists often have links such as the second one, which lead to a known site.</summary>
    [Theory]
    [InlineData("HYPERLINK(\"https://sign-\"&A1&\"/a\",\"Open\")", true)]
    [InlineData("HYPERLINK(\"https://sign-in.example/item/\"&A1,\"Open\")", false)]
    [InlineData("HYPERLINK(CONCATENATE(\"https://sign-in.late\",\"-payload\",A1),\"Open\")", true)]
    [InlineData("HYPERLINK(\"https://\"&LOWER(\"SIGN-IN.EXAMPLE\"),\"Open\")", false)]
    [InlineData("HYPERLINK(\"https://\"&VLOOKUP(\"SIGN-IN.EXAMPLE\",A1:B9,2),\"Open\")", true)]
    [InlineData("HYPERLINK(A1,\"Open\")", false)]
    [InlineData("HYPERLINK(IF(TRUE,\"https://sign-\")&\".example/a\",\"Open\")", true)]
    [InlineData("HYPERLINK(\"https:\"&A1,\"Open\")", true)]
    [InlineData("HYPERLINK(MID(\"xxhttps://sign-in.example/a\",3,99),\"Open\")", true)]
    [InlineData("\"See https://garden.example for the order of \"&A1", false)]
    [InlineData("\"Visit https://garden.example\"&CHAR(10)&\"Thanks\"", false)]
    [InlineData("IF(\"https://garden.example\"=A1,\"yes\",\"no\")", false)]
    [InlineData("HYPERLINK(IF(A1>1,\"https://garden.example\",\"https://b.example\"),\"Open\")", false)]
    [InlineData("SUM(A1:A9)", false)]
    public void SiteFromAnotherCell_IsNotGuessed(string formula, bool hidesSite)
    {
        var (text, hides) = SpreadsheetFormula.Read(formula);

        Assert.Equal(hidesSite, hides);
        Assert.DoesNotContain(text.Split('\n'), line => line is "https://sign-" or "https://" or "https://sign-in.late-payload");
    }

    [Fact]
    public void FormulaThatNeverEnds_IsReadQuickly()
    {
        var elapsed = TimeLimit.Start();
        foreach (var piece in new[] { "(", "CONCAT(", "\"a\"&", "\"", "'", "A(\"https://\"&", "\"a\",(" })
        {
            SpreadsheetFormula.Read("\"" + string.Concat(Enumerable.Repeat(piece, 200_000)));
        }

        TimeLimit.Check(elapsed, seconds: 5);
    }
}
