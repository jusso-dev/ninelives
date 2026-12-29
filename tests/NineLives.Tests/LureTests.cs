using System.Net;
using System.Text;
using NineLives.Core.Models;
using NineLives.Core.Services;
using Xunit;

namespace NineLives.Tests;

/// <summary>Messages and pages without a harmful link or file. What they ask for is the harm.</summary>
public sealed class LureTests
{
    private const string Consent = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=11111111-2222-3333-4444-555555555555&response_type=code&redirect_uri=";

    private static StaticArtifactAnalysisResult Email(string body, string from = "ann@garden-club.org", string subject = "Garden", string headers = "") =>
        new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]).Analyze("a.eml", Encoding.UTF8.GetBytes(
            $"From: Ann <{from}>\r\nTo: bo@contoso.com\r\nSubject: {subject}\r\nMIME-Version: 1.0\r\n{headers}Content-Type: text/html; charset=utf-8\r\n\r\n<html><body>Hello Bo. {body}</body></html>"));

    [Theory]
    [InlineData("NL-MAIL-011", "ann@garden-club.org", "To join the meeting, open <a href='https://microsoft.com/devicelogin'>this page</a> and enter the code F7QKX2M9P")]
    [InlineData("NL-MAIL-011", "ann@garden-club.org", "Go to https://aka.ms/devicelogin. BCDF-GHJK")]
    [InlineData("NL-MAIL-012", "ann@garden-club.org", "<a href='" + Consent + "https%3A%2F%2Fapp.example.net&amp;scope=offline_access%20Mail.ReadWrite'>Open</a>")]
    [InlineData("NL-MAIL-012", "ann@garden-club.org", "<a href='" + Consent + "http%3A%2F%2Flocalhost%3A8400&amp;scope=openid'>Open, and send me the address of the page</a>")]
    [InlineData("NL-MAIL-012", "ann@garden-club.org", "<a href='https://accounts.google.com/o/oauth2/v2/auth?client_id=a&amp;scope=https://mail.google.com/'>Open</a>")]
    [InlineData("NL-MAIL-012", "ann@garden-club.org", "<a href='https://login.microsoftonline.com/common/adminconsent?client_id=11111111-2222-3333-4444-555555555555'>Open</a>")]
    [InlineData("NL-MAIL-012", "ann@garden-club.org", "<a href='https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=a&amp;scope=https%3A%2F%2Fgraph.microsoft.com%2F.default'>Open</a>")]
    [InlineData("NL-MAIL-012", "ann@garden-club.org", "Open https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=a&amp;scope=Mail.Read in your browser")]
    [InlineData("NL-MAIL-014", "dana.reyes@outlook.com", "I would like to change my direct deposit information before the next payroll. What do you need?")]
    [InlineData("NL-MAIL-013", "billing.dept@gmail.com", "Your Norton subscription was renewed for $499.99. If you did not authorize this, call +1 (808) 555-0142 for a refund.")]
    [InlineData("NL-MAIL-014", "dana.ceo@gmail.com", "I need you to buy some gift cards for a client. Send me photos of the codes and keep it between us.")]
    [InlineData("NL-MAIL-014", "accounts@fabrikam.net", "Please note our new bank details for all invoices: DE89 3704 0044 0532 0130 00")]
    [InlineData("NL-MAIL-014", "accounts@fabrikam.net", "Our banking information has changed. BSB 062-000, account number 1234 5678")]
    [InlineData("NL-MAIL-014", "accounts@fabrikam.net", "Our bank details are not the same as before, please use the new ones. BSB 062-000, account number 1234 5678")]
    [InlineData("NL-MAIL-014", "accounts@fabrikam.net", "The bank details are no longer valid, please use the ones below. BSB 062-000, account number 1234 5678")]
    [InlineData("NL-MAIL-014", "accounts@fabrikam.net", "Please pay the invoice for the work in the garden as soon as possible. Our bank\r\ndetails have changed. BSB 062-000, account number 1234 5678")]
    [InlineData("NL-MAIL-014", "accounts@fabrikam.net", "We have a new bank account. BSB 062-000, account number 1234 5678")]
    [InlineData("NL-MAIL-014", "accounts@fabrikam.net", "Our bank details are still being updated, so use the new account below. BSB 062-000, account number 1234 5678")]
    [InlineData("NL-MAIL-014", "accounts@fabrikam.net", "Our bank details have not changed for old invoices. For this one, use our new account: BSB 062-000, account number 1234 5678")]
    public void EmailWithALure_IsSuspicious(string rule, string from, string body)
    {
        var result = Email(body, from);

        Assert.Equal((rule, "High"), (Assert.Single(result.MatchedRules).RuleId, result.MatchedRules[0].Severity));
        Assert.Equal(ThreatVerdict.Suspicious, result.Verdict);
        Assert.NotEmpty(AttackTechniqueMapper.Map([], [result]));
    }

    /// <summary>In other words or another language, somebody has to look at it.</summary>
    [Theory]
    [InlineData("Unsere Bankverbindung hat sich ge\u00E4ndert. IBAN: DE89 3704 0044 0532 0130 00", ThreatVerdict.Unknown)]
    [InlineData("Nos coordonn\u00E9es bancaires ont chang\u00E9 : DE89 3704 0044 0532 0130 00", ThreatVerdict.Unknown)]
    [InlineData("Please pay into the account below from now on. BSB 062-000, account number 1234 5678", ThreatVerdict.Unknown)]
    [InlineData("Please pay the invoice. BSB 062-000, account number 1234 5678", ThreatVerdict.Benign)]
    [InlineData("Unsere Bankverbindung hat sich ge\u00E4ndert. Wir rufen Sie an.", ThreatVerdict.Benign)]
    [InlineData("Unsere Bankverbindung hat sich nicht ge\u00E4ndert. Ihr Konto ist ab sofort auch in der App. IBAN: DE89 3704 0044 0532 0130 00", ThreatVerdict.Benign)]
    [InlineData("The payment terms on your invoice have been updated. The bank holiday opening hours are different. BSB 062-000, account number 1234 5678", ThreatVerdict.Benign)]
    [InlineData("Please note the updated payment information on page 2 and find the new payment details for order 4711. BSB 062-000, account number 1234 5678", ThreatVerdict.Benign)]
    [InlineData("All other bank charges are ours. Your account manager going forward is Dana. BSB 062-000, account number 1234 5678", ThreatVerdict.Benign)]
    [InlineData("Our payment terms have changed. Our payment portal has a new address. BSB 062-000, account number 1234 5678", ThreatVerdict.Benign)]
    [InlineData("Our bank is closed on New Year's Day. We have updated our bank holiday opening hours. BSB 062-000, account number 1234 5678", ThreatVerdict.Benign)]
    [InlineData("We have moved to the building next to the bank. Our bank details are on the new website. BSB 062-000, account number 1234 5678", ThreatVerdict.Benign)]
    [InlineData("If somebody tells you that our bank details have changed, call us. BSB 062-000, account number 1234 5678", ThreatVerdict.Benign)]
    [InlineData("We will never send our new bank details by email. BSB 062-000, account number 1234 5678", ThreatVerdict.Benign)]
    [InlineData("We do not write to you about new bank details. BSB 062-000, account number 1234 5678", ThreatVerdict.Benign)]
    [InlineData("We will never send you an email with our new bank details. BSB 062-000, account number 1234 5678", ThreatVerdict.Benign)]
    [InlineData("We will never tell you by email that our bank details have changed. BSB 062-000, account number 1234 5678", ThreatVerdict.Benign)]
    [InlineData("Do not send the payment to the old account as our bank details have changed. BSB 062-000, account number 1234 5678", ThreatVerdict.Suspicious)]
    [InlineData("Please do not send any more money there, our bank details have changed. BSB 062-000, account number 1234 5678", ThreatVerdict.Suspicious)]
    [InlineData("Do not send payments to the old account as our bank details have changed. BSB 062-000, account number 1234 5678", ThreatVerdict.Suspicious)]
    [InlineData("New bank details: BSB 062-000, account number 1234 5678", ThreatVerdict.Unknown)]
    [InlineData("Bank details have changed. BSB 062-000, account number 1234 5678", ThreatVerdict.Unknown)]
    [InlineData("There has been a change to our bank account. BSB 062-000, account number 1234 5678", ThreatVerdict.Unknown)]
    [InlineData("Please send all future payments to this account instead. BSB 062-000, account number 1234 5678", ThreatVerdict.Unknown)]
    [InlineData("Die Bankverbindung hat sich ge\u00E4ndert. IBAN: DE89 3704 0044 0532 0130 00", ThreatVerdict.Unknown)]
    [InlineData("Bitte beachten Sie unsere ge\u00E4nderte Bankverbindung. IBAN: DE89 3704 0044 0532 0130 00", ThreatVerdict.Unknown)]
    [InlineData("Unsere Kontodaten haben sich ge\u00E4ndert. IBAN: DE89 3704 0044 0532 0130 00", ThreatVerdict.Unknown)]
    [InlineData("Bitte \u00FCberweisen Sie ab sofort auf das folgende Konto. IBAN: DE89 3704 0044 0532 0130 00", ThreatVerdict.Unknown)]
    [InlineData("Uw nieuwe rekening staat klaar. IBAN DE89 3704 0044 0532 0130 00", ThreatVerdict.Benign)]
    [InlineData("Ecco la nuova fattura per conto di Fabrikam e il nuovo estratto conto. IBAN DE89 3704 0044 0532 0130 00", ThreatVerdict.Benign)]
    [InlineData("Voici le nouveau compte rendu. Le montant sera d\u00E9bit\u00E9 \u00E0 partir du 5 janvier. IBAN DE89 3704 0044 0532 0130 00", ThreatVerdict.Benign)]
    [InlineData("Tenga en cuenta el nuevo horario a partir del 5 de enero. IBAN DE89 3704 0044 0532 0130 00", ThreatVerdict.Benign)]
    public void OtherBankAccount_IsUnknownAtBest(string body, ThreatVerdict verdict) =>
        Assert.Equal(verdict, new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.eml", Encoding.UTF8.GetBytes($"From: accounts@fabrikam.net\r\nTo: bo@contoso.com\r\nSubject: Invoice\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}")).Verdict);

    /// <summary>What people, shops, banks and tools really write.</summary>
    [Theory]
    [InlineData("friend@gmail.com", "Dinner was $85.50 each. Call me on 0412 345 678 if you need to cancel for Sunday.")]
    [InlineData("plumber@gmail.com", "Invoice 1043, total $385.00. Questions? Call 0412 345 678.")]
    [InlineData("news@shop.garden-club.org", "Get a $50 gift card when you invite a friend. Share your code today!")]
    [InlineData("friend@gmail.com", "We need a gift card for Dana's birthday. Any ideas?")]
    [InlineData("service@garden-bank.net", "You added a new bank account ending in 1234. Not you? Call us.")]
    [InlineData("service@garden-bank.net", "Your payment details have been updated. Your account number is 2000 1234 5678.")]
    [InlineData("service@garden-shop.net", "Thank you for submitting your updated payment information. Account number: 10023456")]
    [InlineData("accounts@fabrikam.net", "Attached is the revised invoice with our payment details: BSB 062-000, account 12345678")]
    [InlineData("service@garden-bank.net", "Welcome! Your new bank account: BSB 062-000, account number 12345678")]
    [InlineData("hr@fabrikam.net", "Our new bank account form is on the intranet. FY25 plan will need your input")]
    [InlineData("security@garden-mail.net", "Check your devices at https://myaccount.google.com/device-activity and sign in with your backup code.")]
    [InlineData("ann@garden-club.org", "<a href='" + Consent + "https%3A%2F%2Fmail.fabrikam.example%2Fcb&amp;scope=openid%20profile'>Sign in</a>")]
    [InlineData("accounts@fabrikam.net", "Our bank details have not changed: BSB 062-000, account 12345678")]
    [InlineData("accounts@fabrikam.net", "Our bank details are still the same, updated prices are attached. BSB 062-000, account 12345678")]
    [InlineData("billing@garden-video.net", "Please update your payment details to keep your subscription.")]
    [InlineData("ann@garden-club.org", "I cannot find the code for the shed. Is it F7QKX2M9P?")]
    [InlineData("ann@garden-club.org", "<a href='" + Consent + "https%3A%2F%2Fapp.example.net&amp;scope=openid%20profile%20email'>Sign in</a>")]
    [InlineData("ann@garden-club.org", "<a href='https://www.microsoft.com/de-de/microsoft-365'>Microsoft 365</a>")]
    public void OrdinaryEmail_IsBenign(string from, string body)
    {
        var result = Email(body, from);

        Assert.DoesNotContain(result.MatchedRules, r => r.RuleId is "NL-MAIL-011" or "NL-MAIL-012" or "NL-MAIL-013" or "NL-MAIL-014");
        Assert.Equal(ThreatVerdict.Benign, result.Verdict);
    }

    /// <summary>Whoever looks after money there writes about it, too.</summary>
    [Fact]
    public void EmailOfTheOrganisation_CanNameABankAccount()
    {
        const string body = "Our new bank details are: BSB 062-000, account 1234 5678";

        Assert.DoesNotContain(Email(body, "finance@contoso.com", headers: "Authentication-Results: mx; dmarc=pass\r\n").MatchedRules, r => r.RuleId == "NL-MAIL-014");
        Assert.Contains(Email(body, "finance@contoso.com", headers: "Authentication-Results: mx; dmarc=none\r\n").MatchedRules, r => r.RuleId == "NL-MAIL-014");
    }

    /// <summary>Mail programs of companies block these for good reasons, whatever is in them.</summary>
    [Theory]
    [InlineData("NL-MAIL-005", "wifi.mobileconfig profile.terminal open.inetloc plan.webloc plan.command run.scpt notes.ahk notes.a3x plan.pyzw old.shs plan.inf")]
    [InlineData("NL-MAIL-006", "setup.dmg setup.pkg update.msp update.msixbundle app.apk app.ipa plan.accde plan.mdb game.csproj tool.vsix tool.oxt plan.odb tool.appimage")]
    public void AttachmentThatStartsSomething_IsNamed(string rule, string names)
    {
        foreach (var name in names.Split(' '))
        {
            var email = $"From: Ann <ann@garden-club.org>\r\nTo: bo@contoso.com\r\nSubject: Plan\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nHello Bo\r\n" +
                $"--b\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"{name}\"\r\n\r\nOur garden opens in March.\r\n--b--\r\n";

            Assert.Contains(new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.eml", Encoding.UTF8.GetBytes(email)).MatchedRules, r => r.RuleId == rule && r.MatchedIndicators.Contains(name));
        }
    }

    /// <summary>A link would do the same, but filters see it.</summary>
    [Theory]
    [InlineData("<html><meta http-equiv=refresh content='0;url=https://collect.sign-in.example.net/#bo@contoso.com'></html>", true)]
    [InlineData("<html><script>location.href = 'https://collect.sign-in.example.net/a'</script></html>", true)]
    [InlineData("<html><meta http-equiv=refresh content='0;url=https://intranet.contoso.com/a'></html>", false)]
    [InlineData("<html><meta http-equiv=refresh content='0;url=index.html'></html>", false)]
    [InlineData("<html><p>Our garden opens in March.</p></html>", false)]
    public void AttachedRedirect_IsNoticed(string page, bool isNoticed)
    {
        var email = $"From: Ann <ann@garden-club.org>\r\nTo: bo@contoso.com\r\nSubject: Voicemail\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nHello Bo\r\n" +
            $"--b\r\nContent-Type: text/html\r\nContent-Disposition: attachment; filename=\"voicemail.html\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{Convert.ToBase64String(Encoding.UTF8.GetBytes(page))}\r\n--b--\r\n";
        var result = new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]).Analyze("a.eml", Encoding.UTF8.GetBytes(email));

        Assert.Equal(isNoticed, result.MatchedRules.Any(r => r.RuleId == "NL-MAIL-015"));
        Assert.Equal(isNoticed ? 25 : 0, isNoticed ? result.MatchedRules.Count * 25 : 0);
        Assert.Equal(isNoticed, result.Verdict == ThreatVerdict.Suspicious);
    }

    [Theory]
    [InlineData("<title>Meeting</title><p>Your code: F7QKX2M9P</p><a href='https://microsoft.com/devicelogin'>Continue</a>", 50)]
    [InlineData("<title>Documents</title><div class=bar>https://login.microsoftonline.com/common/oauth2</div><div><input type=password></div>", 50)]
    [InlineData("<title>Forum</title><p>I am sent to login.microsoftonline.com again and again.</p>LONG<input type=password>", 0)]
    [InlineData("<title>Tools</title><p>Open microsoft.com/devicelogin and enter the code.</p>LONG", 0)]
    public void PageWithALure_IsNoticed(string html, int score) =>
        Assert.Equal(score, PageInspector.Inspect(html.Replace("LONG", string.Concat(Enumerable.Repeat("<p>Our garden opens in March.</p>", 200)), StringComparison.Ordinal), new Uri("https://garden.example/")).Score);

    [Theory]
    [InlineData("https://microsoft.com/devicelogin", "Suspicious")]
    [InlineData(Consent + "https%3A%2F%2Fapp.example.net&scope=Files.ReadWrite.All", "Suspicious")]
    [InlineData(Consent + "https%3A%2F%2Fapp.example.net&scope=openid", "Benign")]
    public async Task GenuinePageForAccess_IsJudgedByItsAddress(string address, string verdict)
    {
        var guard = new SsrfGuard((_, _) => Task.FromResult<IPAddress[]>([IPAddress.Parse("93.184.216.34")]));
        var result = await new PhishingInspector(guard, (_, _) => new Answer(), new StaticArtifactAnalyzer(new IocExtractor())).InspectAsync(address);

        Assert.Equal(verdict, result.Verdict.ToString());
    }

    /// <summary>Microsoft redirects between its own sites, which all have words such as "login" in their addresses.</summary>
    [Fact]
    public async Task GenuinePageForACode_IsNotCalledMalicious()
    {
        var guard = new SsrfGuard((_, _) => Task.FromResult<IPAddress[]>([IPAddress.Parse("93.184.216.34")]));
        var inspector = new PhishingInspector(guard, (_, _) => new Answer(new() { ["microsoft.com"] = "https://login.microsoftonline.com/common/oauth2/deviceauth" }), new StaticArtifactAnalyzer(new IocExtractor()));

        var code = await inspector.InspectAsync("https://microsoft.com/devicelogin");
        var signIn = await inspector.InspectAsync("https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=a&scope=openid");

        Assert.Equal((ThreatVerdict.Suspicious, 30, 2), (code.Verdict, code.RiskScore, code.RedirectChain.Count));
        Assert.Equal((ThreatVerdict.Benign, 0), (signIn.Verdict, signIn.RiskScore));
    }

    /// <summary>Anyone can rent space on an address that belongs to a brand, and send a link of the brand there.</summary>
    [Theory]
    [InlineData("www.bing.com", "https://gardenfiles.z13.web.core.windows.net/a", true)]
    [InlineData("www.google.com", "https://storage.googleapis.com/gardenfiles/a.html", true)]
    [InlineData("www.amazon.com", "https://s3.amazonaws.com/gardenfiles/a.html", true)]
    [InlineData("microsoft.com", "https://login.microsoftonline.com/a", false)]
    public async Task RedirectToRentedSpace_IsOneToAnotherSite(string host, string target, bool isOther)
    {
        var guard = new SsrfGuard((_, _) => Task.FromResult<IPAddress[]>([IPAddress.Parse("93.184.216.34")]));
        var inspector = new PhishingInspector(guard, (_, _) => new Answer(new() { [host] = target }), new StaticArtifactAnalyzer(new IocExtractor()));

        var result = await inspector.InspectAsync($"https://{host}/ck/a");

        Assert.Equal(isOther, result.Findings.Any(f => f.Contains("Cross-domain redirect", StringComparison.Ordinal)));
    }

    private sealed class Answer(Dictionary<string, string>? redirects = null) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(redirects?.GetValueOrDefault(request.RequestUri!.Host) is { } target ? new HttpResponseMessage(HttpStatusCode.Found) { Headers = { Location = new Uri(target) } }
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("<title>Sign in to your account</title><p>Microsoft and a few more words</p>", Encoding.UTF8, "text/html") });
    }

    /// <summary>Fraudsters send real invoices and appointments, so the sender passes every check. The number is in the note.</summary>
    [Theory]
    [InlineData("service@paypal.com", "Your subscription was renewed and $399.99 will be charged today. If you did not authorize this payment, call us at +1 (555) 010-0199.", ThreatVerdict.Unknown, "also sends what its customers write")]
    [InlineData("dse@docusign.net", "Your membership will be renewed for $249.99. To cancel, contact support: 1-555-010-0199.", ThreatVerdict.Unknown, "also sends what its customers write")]
    [InlineData("office@garden.example.org", "Your subscription was renewed for $49.99. If you did not authorize this, call +1 555 010 0199.", ThreatVerdict.Unknown, "whose number that is")]
    [InlineData("service@paypal.com", "Your subscription was renewed for $1,499.99. Did not authorize this? Call us at (888)555-0100.", ThreatVerdict.Unknown, "also sends what its customers write")]
    [InlineData("service@paypal.com", "Your subscription was renewed for $499.99. To cancel, call 18885550100.", ThreatVerdict.Unknown, "also sends what its customers write")]
    [InlineData("ana@contoso.com", "Your subscription was renewed for $49.99. To cancel, call +1 555 010 0199.", ThreatVerdict.Benign, null)]
    [InlineData("service@paypal.com", "Ihr Abonnement wurde verl\u00E4ngert, und 399,99 \u20AC werden heute abgebucht. Wenn Sie das nicht veranlasst haben, rufen Sie uns an: +49 30 5550 1234.", ThreatVerdict.Unknown, "also sends what its customers write")]
    [InlineData("service@paypal.com", "Votre abonnement sera renouvel\u00E9 pour 399,99 \u20AC. Pour l'annuler, appelez le +33 1 55 50 12 34.", ThreatVerdict.Unknown, "also sends what its customers write")]
    [InlineData("service@paypal.com", "Su suscripci\u00F3n se ha renovado por 399,99 \u20AC. Para cancelar, llame al +34 915 550 123.", ThreatVerdict.Unknown, "also sends what its customers write")]
    [InlineData("service@paypal.com", "Il suo abbonamento \u00E8 stato rinnovato per 399,99 \u20AC. Per il rimborso chiami il +39 06 5550 1234.", ThreatVerdict.Unknown, "also sends what its customers write")]
    [InlineData("service@paypal.com", "Uw abonnement is verlengd voor 399,99 EUR. Wilt u opzeggen, bel dan +31 20 555 0123.", ThreatVerdict.Unknown, "also sends what its customers write")]
    // Bills, newsletters and bookings have the same words, and do not want a call
    [InlineData("bill@phone.example.org", "Your subscription: $89.00 will be charged on 5 January. To dispute a charge, call 1-800-555-0100.", ThreatVerdict.Benign, null)]
    [InlineData("news@spotify.com", "Get $20 off your subscription. You can cancel your subscription at any time. Customer service: 1-800-555-0100.", ThreatVerdict.Benign, null)]
    [InlineData("noreply@booking.com", "Your room costs EUR 240.00, which will be charged to your card. Free cancellation until 5 January. Phone: +49 30 5550 1234.", ThreatVerdict.Benign, null)]
    // Receipts and reminders that do not want a call
    [InlineData("service@paypal.com", "You sent a payment of $12.00 USD to Garden Services. It can take a few moments to appear in your account.", ThreatVerdict.Benign, null)]
    [InlineData("news@microsoft.com", "Your subscription renews on 5 January for $99.99. To cancel, turn off recurring billing in your account.", ThreatVerdict.Benign, null)]
    [InlineData("office@garden.example.org", "We have moved. Call us at +1 555 010 0199 when you need something.", ThreatVerdict.Benign, null)]
    [InlineData("bill@energy.example.org", "Hotline: 0800 555 0123, Monday to Friday from 8 to 18 o'clock.\r\n\r\nDear customer, thank you for your trust. We have read your meter in December. You find the details in your account, together with the bills of the last two years and an overview of what you have used in each month. Your subscription costs $89.00, which will be charged on 5 January.\r\n\r\nTerms: You can cancel at the end of each month in your account.", ThreatVerdict.Benign, null)]
    public void NumberInANote_IsNotClearedByTheServiceThatSendsIt(string from, string text, ThreatVerdict verdict, string? reason)
    {
        var domain = from[(from.IndexOf('@', StringComparison.Ordinal) + 1)..];
        var email = $"Authentication-Results: mx.contoso.com; spf=pass smtp.mailfrom={domain}; dkim=pass header.d={domain}; dmarc=pass header.from={domain}\r\nFrom: {from}\r\nTo: tom@contoso.com\r\nSubject: Invoice\r\n\r\n{text}\r\n";

        var result = new StaticArtifactAnalyzer(new IocExtractor(), ownDomains: ["contoso.com"]).Analyze("a.eml", System.Text.Encoding.UTF8.GetBytes(email));

        Assert.Equal(verdict, result.Verdict);
        Assert.Equal(reason is not null, result.Findings.Any(f => f.Contains(reason ?? "telephone number", StringComparison.Ordinal)));
    }

    /// <summary>The same words as somebody reads them, but not as they are in the email.</summary>
    [Theory]
    [InlineData("If you did not author<span style='display:none'>xq</span>ize this, call +1 (808) 555-0142.")]
    [InlineData("If you did not author<!-- xq -->ize this, call +1 (808) 555-0142.")]
    [InlineData("If you did not<br>authorize this, call<br>+1 (808) 555-0142.")]
    [InlineData("<div>If you did not</div><div>authorize this, call</div><div>+1 (808) 555-0142.</div>")]
    [InlineData("If you did n\u043Et auth\u043Erize this, call +1 (808) 555-0142.")]
    [InlineData("If you did not authorize this, call 1 8 0 8 5 5 5 0 1 4 2.")]
    [InlineData("If you did not authorize this, <a href='tel:+18085550142'>call us</a>.")]
    [InlineData("Si vous n'avez pas autorise\u0301 ce paiement, appelez le +33 1 55 50 12 34.")]
    [InlineData("If you did not auth\u0585rize this, \u0441\u0430\u04CF\u04CF +1 (808) 555-0142.")]
    [InlineData("Si vous n'avez pas autoris\u00E9 ce paiement, \u0430ppelez le +33 1 55 50 12 34.")]
    [InlineData("<style>.a{color:red} @media (max-width:600px){.y{display:none}} p span.x, .z {display:none}</style>If you did not author<span class='b x'>xq</span>ize <b class=y>this</b>, call +1 (808) 555-0142.")]
    [InlineData("<style>.x{font-size:0} #y{display:none}</style>If you did not author<span class=x>xq</span>ize this, <i id=y>on Monday, </i>call +1 (808) 555-0142.")]
    [InlineData("<style>.x{display:none} span{font-size:14px}</style>If you did not author<span class=x>xq</span>ize this, call +1 (808) 555-0142.")]
    [InlineData("<style>@media (min-width:5000px){.r{display:none}} .never .r{display:none}</style><b class=r>If you did not authorize this, <a href='tel:+18085550142'>call us</a>.</b>")]
    [InlineData("<style>.x{font-size:0} .y{font-size:16px}</style><span class=x><b class=y>If you did not authorize this, <a href='tel:+18085550142'>call us</a>.</b></span>")]
    [InlineData("<STYLE type='text/css'><!-- .x{display:none!important} .x{display:inline} --></STYLE>If you did not author<span class=x style='display:block'>xq</span>ize this, call +1 (808) 555-0142.")]
    [InlineData("<style>@media (max-width:600px),(max-width:500px){.y{display:none}} .x{display:none}</style>If you did not <span class=x>garden </span><b class=y>authorize</b> this, call +1 (808) 555-0142.")]
    [InlineData("<style>@media not all and (min-width:5000px){.x{display:none}}</style>If you did not author<span class=x>xq</span>ize this, call +1 (808) 555-0142.")]
    [InlineData("If you did not auth\u043Er\u0131ze this, call +1 (808) 555-0142.")]
    [InlineData("If you did not authorize this, <a href='tel:+61255501234'>call us</a>.")]
    [InlineData("If you did not authorize this, <a href='tel:%2B%31%38%30%38%35%35%35%30%31%34%32'>call us")]
    [InlineData("<pre>If you did not\r\nauthorize this, call\r\n+1 (808) 555-0142.</pre>")]
    public void CallAboutAPaymentInOtherSpellings_IsNotCleared(string call)
    {
        var email = $"From: Garden <billing@garden.example>\r\nTo: tom@contoso.com\r\nSubject: Invoice\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><body><p>Your subscription was renewed for 399,99 $.</p><p>{call}</p></body></html>";

        var result = new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.eml", System.Text.Encoding.UTF8.GetBytes(email));

        Assert.Equal(ThreatVerdict.Unknown, result.Verdict);
        Assert.Contains(result.Findings, f => f.Contains("announces a payment (399,99 $)", StringComparison.Ordinal));
    }

    /// <summary>An account can be stolen without a link. People also write about passwords of files, and banks warn.</summary>
    [Theory]
    [InlineData("Please reply with your password to keep your mailbox.", ThreatVerdict.Unknown)]
    [InlineData("Send me the six-digit code when it arrives.", ThreatVerdict.Unknown)]
    [InlineData("Tell us the code that you receive by text message.", ThreatVerdict.Unknown)]
    [InlineData("Bitte antworten Sie mit Ihrem Benutzernamen und Ihrem Passwort.", ThreatVerdict.Unknown)]
    [InlineData("Merci de nous envoyer votre mot de passe.", ThreatVerdict.Unknown)]
    [InlineData("Send us the 6-digit verification code.", ThreatVerdict.Unknown)]
    [InlineData("Reply with your full name, email address and password.", ThreatVerdict.Unknown)]
    [InlineData("Reply to this email with the following information: your user name and password.", ThreatVerdict.Unknown)]
    [InlineData("We could not verify your account details so please reply with your password.", ThreatVerdict.Unknown)]
    [InlineData("We need you to send your password to this address.", ThreatVerdict.Unknown)]
    [InlineData("I need you to send your password to me.", ThreatVerdict.Unknown)]
    [InlineData("Veuillez envoyer votre mot de passe.", ThreatVerdict.Unknown)]
    [InlineData("Veuillez r\u00E9pondre \u00E0 ce message avec votre mot de passe.", ThreatVerdict.Unknown)]
    [InlineData("Debe enviar su contrase\u00F1a.", ThreatVerdict.Unknown)]
    [InlineData("Responde con tu contrase\u00F1a.", ThreatVerdict.Unknown)]
    [InlineData("Deve inviare la sua password.", ThreatVerdict.Unknown)]
    [InlineData("Give me your PIN.", ThreatVerdict.Unknown)]
    [InlineData("We will never, under any circumstances, ask you to send us your password.", ThreatVerdict.Benign)]
    [InlineData("Please provide your confirmation code to help us find your booking.", ThreatVerdict.Benign)]
    [InlineData("Please provide your confirmation code to the service desk on arrival.", ThreatVerdict.Benign)]
    [InlineData("Please reply with your order number. Your password stays the same.", ThreatVerdict.Benign)]
    [InlineData("You can change your password at any time. Send us your feedback.", ThreatVerdict.Benign)]
    [InlineData("Antworten Sie nicht mit Ihrem Passwort.", ThreatVerdict.Benign)]
    [InlineData("Nobody from our team will ask you to give them your PIN.", ThreatVerdict.Benign)]
    [InlineData("Tell me how you reset your password.", ThreatVerdict.Benign)]
    [InlineData("If you do not want to lose your mailbox, reply with your password.", ThreatVerdict.Unknown)]
    [InlineData("This is an automated message, we ask you to reply with your password.", ThreatVerdict.Unknown)]
    [InlineData("In this message we kindly ask you to reply with your password.", ThreatVerdict.Unknown)]
    [InlineData("Please reply to this email and confirm your password.", ThreatVerdict.Unknown)]
    [InlineData("Please reply with your login email and password.", ThreatVerdict.Unknown)]
    [InlineData("Send us an email with your password.", ThreatVerdict.Unknown)]
    [InlineData("You do not need to send us your password.", ThreatVerdict.Benign)]
    [InlineData("Nous ne vous demanderons jamais de nous communiquer votre mot de passe.", ThreatVerdict.Benign)]
    [InlineData("Nunca le pediremos que nos env\u00EDe su contrase\u00F1a.", ThreatVerdict.Benign)]
    [InlineData("Send us an email to recover your password.", ThreatVerdict.Benign)]
    [InlineData("Give us a call to unlock your PIN.", ThreatVerdict.Benign)]
    [InlineData("Emails that ask you to send us your password are not from us.", ThreatVerdict.Benign)]
    [InlineData("Reply to this email and we will send you your password.", ThreatVerdict.Benign)]
    [InlineData("Your mailbox is not verified - reply with your password.", ThreatVerdict.Unknown)]
    [InlineData("As we could not verify your account you must reply with your password.", ThreatVerdict.Unknown)]
    [InlineData("If you ignore this message and do not reply with your password, your mailbox will be deleted.", ThreatVerdict.Unknown)]
    [InlineData("Reply with the details we need: your user name and password.", ThreatVerdict.Unknown)]
    [InlineData("Reply to this message and enter your password.", ThreatVerdict.Unknown)]
    [InlineData("Send us an email straight away with your password.", ThreatVerdict.Unknown)]
    [InlineData("Do not ignore this request: reply with your password.", ThreatVerdict.Unknown)]
    [InlineData("So that we can restore your account, send us your password.", ThreatVerdict.Unknown)]
    [InlineData("We will never call, text or email you and ask you to send us your password.", ThreatVerdict.Benign)]
    [InlineData("We will never call you and tell you to send us your PIN.", ThreatVerdict.Benign)]
    [InlineData("To respond to this invitation, sign in and confirm your password.", ThreatVerdict.Benign)]
    [InlineData("If you get such an email, do not reply with your password.", ThreatVerdict.Benign)]
    [InlineData("You must never send us your password.", ThreatVerdict.Benign)]
    [InlineData("Your mailbox could not be verified and we require you to reply with your password.", ThreatVerdict.Unknown)]
    [InlineData("You never verified your mailbox, so the IT team asks you to reply with your password.", ThreatVerdict.Unknown)]
    [InlineData("Please reply to this email and kindly confirm your password.", ThreatVerdict.Unknown)]
    [InlineData("Reply with your log in name and password.", ThreatVerdict.Unknown)]
    [InlineData("Send us an email for help with your password.", ThreatVerdict.Benign)]
    [InlineData("If you receive such an email delete it and do not reply with your password.", ThreatVerdict.Benign)]
    [InlineData("At no time will you need to send us your password.", ThreatVerdict.Benign)]
    [InlineData("Give us your customer number and we send you your PIN.", ThreatVerdict.Benign)]
    [InlineData("We will not ask our customers to call us and give us the security code.", ThreatVerdict.Benign)]
    [InlineData("Don't ask any questions, just send me the verification code.", ThreatVerdict.Unknown)]
    [InlineData("If you ignore this message and do not reply with your password, you will lose your mailbox.", ThreatVerdict.Unknown)]
    [InlineData("Your mailbox will be deleted if you ignore this message and do not reply with your password.", ThreatVerdict.Unknown)]
    [InlineData("Send us an email to this address with your user name and password.", ThreatVerdict.Unknown)]
    [InlineData("We do not call you and ask you to give us your PIN.", ThreatVerdict.Benign)]
    [InlineData("Our bank never calls, texts or asks you to give us your PIN.", ThreatVerdict.Benign)]
    [InlineData("We could not verify your account and ask you to reply with your password.", ThreatVerdict.Unknown)]
    [InlineData("The bank never received your confirmation and asks you to reply with your password.", ThreatVerdict.Unknown)]
    [InlineData("We never received your confirmation and ask you to reply with your password.", ThreatVerdict.Unknown)]
    [InlineData("Your account will stay safe if you ignore such messages and do not reply with your password.", ThreatVerdict.Benign)]
    [InlineData("If you get such an email delete it and do not reply with your password as you may lose your account.", ThreatVerdict.Benign)]
    [InlineData("Our staff must not ask callers to phone us and give us the security code.", ThreatVerdict.Benign)]
    [InlineData("We will not ask any customer to call us and give us the security code.", ThreatVerdict.Benign)]
    [InlineData("If you ignore this message and do not reply with your password as soon as possible, your mailbox will be deleted.", ThreatVerdict.Unknown)]
    [InlineData("If you ignore this message and do not reply with your password, your mailbox will be removed.", ThreatVerdict.Unknown)]
    [InlineData("Your access will be restricted if you ignore this message and do not reply with your password.", ThreatVerdict.Unknown)]
    [InlineData("As we can't ask everyone by phone, please reply with your password.", ThreatVerdict.Unknown)]
    [InlineData("Do not ask any of your colleagues about this, just reply with your password.", ThreatVerdict.Unknown)]
    [InlineData("Do not ask any other questions, just reply with your password.", ThreatVerdict.Unknown)]
    [InlineData("We will not come to your home and ask you to give us your PIN.", ThreatVerdict.Benign)]
    [InlineData("Our bank never calls you at home and asks you to give us your PIN.", ThreatVerdict.Benign)]
    [InlineData("We could not open your mailbox and ask you to reply with your password.", ThreatVerdict.Unknown)]
    [InlineData("You never activated your account and our IT team asks you to reply with your password.", ThreatVerdict.Unknown)]
    [InlineData("We could not ask your manager to approve this, so please reply with your password.", ThreatVerdict.Unknown)]
    [InlineData("If you get such an email delete it and do not reply with your password or you may lose your account.", ThreatVerdict.Benign)]
    [InlineData("If you get such an email delete it and do not reply with your password as this may get your account blocked.", ThreatVerdict.Benign)]
    [InlineData("We will not ask any of our online banking customers to call us and give us the security code.", ThreatVerdict.Benign)]
    [InlineData("We do not call to verify accounts and ask you to give us your PIN.", ThreatVerdict.Benign)]
    [InlineData("We kindly ask you to reply with your user name and password.", ThreatVerdict.Unknown)]
    [InlineData("If you do not reply with your password within 24 hours, your mailbox will be closed.", ThreatVerdict.Unknown)]
    [InlineData("Do not lose your mailbox: reply with your password.", ThreatVerdict.Unknown)]
    [InlineData("Send your user name and password to helpdesk@mail-garden.example.", ThreatVerdict.Unknown)]
    [InlineData("Responda con su nombre y su contrase\u00F1a.", ThreatVerdict.Unknown)]
    [InlineData("Send us a message if you forgot your password. Give us a call if you have lost your PIN.", ThreatVerdict.Benign)]
    [InlineData("We will send your password reset link to this address.", ThreatVerdict.Benign)]
    [InlineData("We send your new password to this address.", ThreatVerdict.Benign)]
    [InlineData("If anyone asks you to reply with your password, call us.", ThreatVerdict.Benign)]
    [InlineData("Wir senden Ihnen Ihren Rabattcode per E-Mail. Schreiben Sie uns, wenn Sie Ihr Passwort vergessen haben.", ThreatVerdict.Benign)]
    [InlineData("Nous vous envoyons votre mot de passe.", ThreatVerdict.Benign)]
    [InlineData("Le enviamos su contrase\u00F1a.", ThreatVerdict.Benign)]
    [InlineData("Le inviamo la sua password.", ThreatVerdict.Benign)]
    [InlineData("Can you send me the password for the file?", ThreatVerdict.Benign)]
    [InlineData("We will never ask you to send us your password.", ThreatVerdict.Benign)]
    [InlineData("Don't reply with your password.", ThreatVerdict.Benign)]
    [InlineData("Your verification code is 482913. Do not give it to anyone.", ThreatVerdict.Benign)]
    [InlineData("Send me your postcode, and tell us the discount code.", ThreatVerdict.Benign)]
    [InlineData("Choose a new password in your account. Reply to this email if you have questions.", ThreatVerdict.Benign)]
    public void RequestForAPassword_IsNotCleared(string text, ThreatVerdict verdict) => Assert.Equal(verdict, Email(text).Verdict);

    [Theory]
    [InlineData("five")]
    [InlineData("Steam")]
    [InlineData("Steam", "Are you able to buy")]
    [InlineData("Steam", "Your task today is to purchase")]
    public void GiftCardsOnTwoLines_AreNoticed(string first, string start = "I need you to buy")
    {
        var text = $"{start}\r\n{first} gift cards for a client.\r\nSend me photos of the codes.";

        var result = new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.eml", Encoding.ASCII.GetBytes($"From: dana.ceo@gmail.com\r\nTo: bo@contoso.com\r\nSubject: Client\r\n\r\n{text}\r\n"));

        Assert.Contains(result.MatchedRules, r => r.RuleId == "NL-MAIL-014");
    }

    /// <summary>A notice about attacks is no attack, but whoever only names attackers can be one.</summary>
    [Theory]
    [InlineData("Attackers send messages that ask you to paste a command into PowerShell. Report them.", ThreatVerdict.Benign)]
    [InlineData("Attackers send messages that ask you to paste a command into PowerShell. To be safe, open PowerShell and paste this.", ThreatVerdict.Unknown)]
    [InlineData("To stop attackers who want your account, open PowerShell and paste the text.", ThreatVerdict.Unknown)]
    [InlineData("To stop hackers who want your account press Windows + R, then Ctrl + V and Enter.", ThreatVerdict.Unknown)]
    [InlineData("Scammers ask visitors to paste a command into PowerShell. Report them.", ThreatVerdict.Benign)]
    [InlineData("Scammers tell people that they should press Windows + R.", ThreatVerdict.Benign)]
    [InlineData("To stop hackers who want access to your account press Windows + R, then Ctrl + V and Enter.", ThreatVerdict.Unknown)]
    [InlineData("This message asks you to open PowerShell and paste the text.", ThreatVerdict.Unknown)]
    public void NoticeAboutCommands_IsNoRequest(string text, ThreatVerdict verdict) => Assert.Equal(verdict, Email(text).Verdict);

    [Fact]
    public void GiftCardsInTwoParagraphs_AreNoticed() =>
        Assert.Contains(Email("<p>I need you to buy</p><p>Steam gift cards for a client.</p><p>Send me photos of the codes.</p>", "dana.ceo@gmail.com").MatchedRules, r => r.RuleId == "NL-MAIL-014");

    /// <summary>The same word again and again, which an expression can read in more than one way.</summary>
    [Theory]
    [InlineData("never phone", "phone")]
    [InlineData("never", "calls, texts or")]
    [InlineData("not", "come and")]
    [InlineData("attackers", "want people")]
    [InlineData("never send", "you any")]
    [InlineData("reply", "with and")]
    public void SameWordAgainAndAgain_HasAnEnd(string first, string word)
    {
        var elapsed = TimeLimit.Start();
        var text = $"{first} {string.Concat(Enumerable.Repeat($"{word} ", 60))}reply with your password";

        Email(string.Join(". ", Enumerable.Repeat(text, 200)));

        TimeLimit.Check(elapsed, seconds: 5);
    }

    /// <summary>Many elements, many rules, and names that are all different.</summary>
    [Theory]
    [InlineData("b,", "b{opacity:1}", "<b>")]
    [InlineData(".x.b{opacity:0}", "", "<b class='x N b'>")]
    public void StylesThatAreALotOfWork_HaveAnEnd(string rule, string last, string element)
    {
        var elapsed = TimeLimit.Start();
        var page = $"<style>{string.Concat(Enumerable.Repeat(rule, 3_000))}{last}</style>{string.Concat(Enumerable.Range(0, 150_000).Select(i => element.Replace("N", $"n{i}", StringComparison.Ordinal)))}Hello";

        new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.html", Encoding.ASCII.GetBytes(page));

        TimeLimit.Check(elapsed, seconds: 15);
    }

    /// <summary>Nobody writes like that for people, whatever it is for. Templates hide lines of their own, and whole cells.</summary>
    [Theory]
    [InlineData("Your mail<span style='display:none'>xq</span>box is full.", "mail\u2026box")]
    [InlineData("Your mail<span style='font-size:0'>7<b>q</b></span>box is full.", "mail\u2026box")]
    [InlineData("Your mail<span style='display:none'>xq</span>&#98;ox is full.", "mail\u2026box")]
    [InlineData("Your mail<span style='display:none'>\u0434\u0430</span>box is full.", "mail\u2026box")]
    [InlineData("<a>Home</a><span style='font-size:0'>&nbsp;</span><a>shop</a>", null)]
    [InlineData("<span>Home</span><span style='font-size:0'>x</span><span>Shop</span>", null)]
    [InlineData("Your mail<span style='display:none'>xq</span>&Tab;<b>box</b> is full.", "mail\u2026box")]
    [InlineData("Your mail<span style='display:none'>xq</span><x>box</x> is full.", "mail\u2026box")]
    [InlineData("Your mail<a style='display:none'>xq</a>box is full.", "mail\u2026box")]
    [InlineData("Your mail<a></a><span style='display:none'>xq</span>box is full.", "mail\u2026box")]
    [InlineData("Your mail<span style='display:none'>xq</span><a>box</a> is full.", "mail\u2026box")]
    [InlineData("<label>Search<span style='display:none'>the site</span></label><button>go</button>", null)]
    [InlineData("<a>home</a><a><span style='display:none'>x</span>shop</a>", null)]
    [InlineData("<a>Inbox<span style='display:none'>0</span></a><a>sent</a>", null)]
    [InlineData("<div style='display:none'>News from the garden</div>Our garden opens<span style='display:none'> soon</span> in March.", null)]
    [InlineData("Your mail<span style='display:none'> </span>box, and our gar<b>den</b>.", null)]
    [InlineData("<table style='font-size:0'><tr><td style='font-size:14px'>One</td><td style='font-size:14px'>Two</td></tr></table>", null)]
    [InlineData("<style>.long{display:none}</style>Open from Jan<span class=long>uary</span> to Dec<span class=long>ember</span>.", null)]
    public void WordWithSomethingHiddenInIt_IsNotCleared(string text, string? word)
    {
        var email = Email(text);
        var page = new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.html", Encoding.UTF8.GetBytes($"<html><body>{text}</body></html>"));

        Assert.Equal(word is null ? (ThreatVerdict.Benign, ThreatVerdict.Benign) : (ThreatVerdict.Unknown, ThreatVerdict.Unknown), (email.Verdict, page.Verdict));
        Assert.Equal(word is not null, email.Findings.Any(f => f.Contains($"inside of its words ('{word}')", StringComparison.Ordinal)));
    }

    /// <summary>What stands on lines of its own in a list is no request.</summary>
    [Theory]
    [InlineData("For the party we need\nballoons\nnapkins\ngift cards for the teachers\n\nPlease send me the photos from last year.")]
    [InlineData("Things to buy:\nGift cards for the teachers\nNapkins\n\nPlease send me the photos from last year.")]
    [InlineData("Presents to buy\n\nGift cards for the teachers\nNapkins\n\nPlease send me the photos from last year.")]
    [InlineData("Still to buy\nAmazon gift card for Ella\n\nI will send photos of the party.")]
    [InlineData("Things to buy\n\nGift cards for the teachers\nNapkins\n\nPlease send me the photos from last year.")]
    public void ListOfThingsForAParty_IsNoRequest(string text)
    {
        var result = new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.eml", Encoding.ASCII.GetBytes($"From: tom@gmail.com\r\nTo: bo@contoso.com\r\nSubject: Party\r\n\r\n{text}\r\n"));

        Assert.Equal(ThreatVerdict.Benign, result.Verdict);
    }

    /// <summary>Headings are no sentence, so what one asks for is not what the next one names.</summary>
    [Fact]
    public void HeadingsOfANewsletter_AreNoRequest()
    {
        const string page = "<h3>What you need</h3>\n<h3>Gift cards</h3>\n<h3>Send us your photos</h3>";

        var result = new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.eml", System.Text.Encoding.UTF8.GetBytes($"From: Garden Club <garden.club@gmail.com>\r\nTo: tom@contoso.com\r\nSubject: News\r\nMIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\n{page}"));

        Assert.DoesNotContain(result.MatchedRules, r => r.RuleId == "NL-MAIL-014");
    }

    [Theory]
    [InlineData("Your subscription was renewed and $399.99 will be charged. If you did not authorize this\\, call us at +1 (555) 010-0199.", ThreatVerdict.Unknown)]
    [InlineData("We talk about the plan for Tuesday. Call +1 (555) 010-0199 to join.", ThreatVerdict.Benign)]
    [InlineData("Before the call\\, open https://microsoft.com/devicelogin and enter the code F7QKX2M9P.", ThreatVerdict.Unknown)]
    public void NumberInAnInvitation_IsNotCleared(string description, ThreatVerdict verdict)
    {
        var invitation = $"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nSUMMARY:Payment\r\nDTSTART:20261228T090000Z\r\nDESCRIPTION:{description}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

        Assert.Equal(verdict, new StaticArtifactAnalyzer(new IocExtractor()).Analyze("invite.ics", System.Text.Encoding.UTF8.GetBytes(invitation)).Verdict);
    }

    /// <summary>From a private mailbox, neither a long text nor many numbers make it harmless.</summary>
    [Theory]
    [InlineData(240, 0)]
    [InlineData(0, 25)]
    [InlineData(5000, 300)]
    public void CallAboutAPayment_CannotBeHidden(int filler, int numbers)
    {
        var text = $"{string.Concat(Enumerable.Range(0, numbers).Select(i => $"Office {i}: phone 0101 555 0101\r\n"))}Your subscription was renewed for $399.99. If you did not authorize this, tell us. {string.Concat(Enumerable.Repeat("We are happy to help. ", filler / 22))}Call us at +1 (888) 555-0100.";

        var result = new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.eml", System.Text.Encoding.UTF8.GetBytes($"From: a.b@gmail.com\r\nTo: tom@contoso.com\r\nSubject: Invoice\r\n\r\n{text}\r\n"));

        Assert.Contains(result.MatchedRules, r => r.RuleId == "NL-MAIL-013");
    }

    /// <summary>A map in an attached page is no redirect, and a page of somebody else that fills it is.</summary>
    [Theory]
    [InlineData("width=425 height=350", false)]
    [InlineData("style='width:100%;height:100vh'", true)]
    public void AttachedPageWithAFrame_IsARedirectOnlyWhenTheFrameFillsIt(string size, bool isRedirect)
    {
        var page = $"<title>Where we are</title><p>Where we are</p><iframe src='https://maps.garden-club.example/embed?b=1' {size}></iframe>";
        var email = $"From: a@garden.example.org\r\nTo: tom@contoso.com\r\nSubject: Plan\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/html; name=map.html\r\nContent-Disposition: attachment; filename=map.html\r\n\r\n{page}\r\n--b--\r\n";

        Assert.Equal(isRedirect, new StaticArtifactAnalyzer(new IocExtractor()).Analyze("a.eml", System.Text.Encoding.UTF8.GetBytes(email)).MatchedRules.Any(r => r.RuleId == "NL-MAIL-015"));
    }
}
