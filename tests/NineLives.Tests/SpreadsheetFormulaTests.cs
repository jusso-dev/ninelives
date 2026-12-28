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
    [InlineData("'a\"b'!A1&\"https://sign-in\"&\".example/a\"")]
    [InlineData("HYPERLINK(\"https://sign-in\"&\".example/a")]
    [InlineData("))\"https://sign-in\"&\".example/a\"((")]
    public void TextsInAFormula_AreOneAddress(string formula)
    {
        var (text, hidesSite) = SpreadsheetFormula.Read(formula);

        Assert.Contains(Address, text.Split('\n'));
        Assert.False(hidesSite);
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
    [InlineData("HYPERLINK(\"https://\"&LOWER(\"SIGN-IN.EXAMPLE\"),\"Open\")", true)]
    [InlineData("HYPERLINK(A1,\"Open\")", false)]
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
