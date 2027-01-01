using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NineLives.Api;
using NineLives.Core.Configuration;
using NineLives.Core.Interfaces;
using NineLives.Core.Models;
using NineLives.Core.Serialization;
using NineLives.Core.Services;
using NineLives.Orchestrator.Persistence;
using Xunit;

namespace NineLives.Tests;

/// <summary>Running NineLives for a long time: audit shipping, chain verification, backup and monitoring.</summary>
[Collection("DatabaseMaintenance")]
public sealed class OperationsTests : IDisposable
{
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("ninelives-ops-");

    // =========================================================================
    // Audit shipping
    // =========================================================================

    /// <summary>Somebody switches a Logic App off, and the queue is only quiet. One key can serve the playbooks for emails and for incidents.</summary>
    [Fact]
    public async Task PlaybookThatBringsNothingAnyMore_IsNoticed()
    {
        await using var store = new SqliteAuditAndCaseStore(
            Options.Create(new StorageOptions { SqliteConnectionString = "Data Source=:memory:", AuditLogExportPath = string.Empty }), new AuditHashChain(), NullLogger<SqliteAuditAndCaseStore>.Instance);
        var now = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        var count = 0;
        Task Bring(string by, string kind, double daysAgo) => store.SaveCaseAsync(new InvestigationCase(
            $"NL-{++count}", "a", kind, null, null, null, null, null, "High", CaseStatus.Open, by, now.AddDays(-daysAgo), now.AddDays(-daysAgo), 0, ThreatVerdict.Unknown, string.Empty, [], [], [], null, []));
        for (var day = 0; day < 6; day++)
        {
            await Bring("soar", "SampleUpload", 3.1 + day);
            await Bring("soar", "MicrosoftSentinel", 0.5 + day);
            await Bring("long ago", "SampleUpload", 100 + day);
        }

        await Bring("rare", "SampleUpload", 40);
        await Bring("weekend", "SampleUpload", 2.9);

        Assert.Equal(
        [
            new CaseSource("soar", "MicrosoftSentinel", 6, now.AddDays(-0.5), false), new CaseSource("soar", "SampleUpload", 4, now.AddDays(-3.1), true), new CaseSource("long ago", "SampleUpload", 0, now.AddDays(-100), true),
            new CaseSource("rare", "SampleUpload", 0, now.AddDays(-40), false), new CaseSource("weekend", "SampleUpload", 1, now.AddDays(-2.9), false), new CaseSource("never", null, 0, null, false)
        ], await store.GetCaseSourcesAsync(["soar", "long ago", "rare", "weekend", "never"], now));
    }

    [Fact]
    public async Task AuditSearch_CoversTheWholeLedgerAndNotOnlyTheNewestEntries()
    {
        await using var store = new SqliteAuditAndCaseStore(
            Options.Create(new StorageOptions { SqliteConnectionString = "Data Source=:memory:", AuditLogExportPath = string.Empty }), new AuditHashChain(), NullLogger<SqliteAuditAndCaseStore>.Instance);
        Task Append(string actor, string action, string outcome, string details = "{}") =>
            store.AppendAuditAsync(actor, "SocAnalyst", "SAML2", "203.0.113.7", action, "Case", "CASE-1", outcome, details);
        await Append("ana@contoso.com", "case.update", "Success", """{"caseId":"CASE-77%"}""");
        for (var i = 0; i < 150; i++)
        {
            await Append("bob@contoso.com", "case.create", i % 50 == 0 ? "Denied" : "Success");
        }

        var (byActor, actorTotal) = await store.SearchAuditAsync(new AuditQuery("ANA@"));
        var (denied, deniedTotal) = await store.SearchAuditAsync(new AuditQuery(Outcome: "denied", Limit: 2));
        var (byDetail, _) = await store.SearchAuditAsync(new AuditQuery("case-77%"));
        var today = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        Assert.Equal([actorTotal, 0, 0, actorTotal, actorTotal],
        [
            (await store.SearchAuditAsync(new AuditQuery("ANA@", From: today.AddDays(-1), Before: today.AddDays(2)))).TotalMatching, (await store.SearchAuditAsync(new AuditQuery(From: today.AddDays(2)))).TotalMatching,
            (await store.SearchAuditAsync(new AuditQuery(Before: today.AddDays(-1)))).TotalMatching, (await store.SearchAuditAsync(new AuditQuery("ana@", Limit: 1, IsExport: true))).Entries.Count,
            (await store.SearchAuditAsync(new AuditQuery($"{byActor[0].TimestampUtc:yyyy-MM-dd} ", IsExport: true))).Entries.Count(e => e.Actor.StartsWith("ana@", StringComparison.OrdinalIgnoreCase))
        ]);
        var (everything, total) = await store.SearchAuditAsync(new AuditQuery());

        // Somebody copies two cells of a row, or an emoji is where a long text is cut
        Assert.Equal((1L, 1L, 0L), ((await store.SearchAuditAsync(new AuditQuery("ana@contoso.com socanalyst"))).TotalMatching, (await store.SearchAuditAsync(new AuditQuery("case.update Case:CASE-1 Success"))).TotalMatching, (await store.SearchAuditAsync(new AuditQuery($"{new string('a', 1999)}\U0001F600"))).TotalMatching));
        Assert.Equal((1L, 1L), (actorTotal, Assert.Single(byActor).SequenceId));
        Assert.Equal((3L, 2), (deniedTotal, denied.Count));
        Assert.True(denied[0].SequenceId > denied[1].SequenceId);
        Assert.Single(byDetail);
        Assert.Equal((151L, 100, 151L), (total, everything.Count, everything[0].SequenceId));
        Assert.Equal(0, (await store.SearchAuditAsync(new AuditQuery("_ob@"))).TotalMatching); // no wildcards

        // However the details are written in the database
        const string comment = """Überprüfung: "a_b" & 100% of C:\Temp <x>""";
        await store.AppendAuditAsync(new LedgerEntry(new AuditActor("eve@corp.local", "SocAnalyst", "SAML2", "203.0.113.7"), "case.update", "InvestigationCase", "CASE-odd", "Success", new() { ["comment"] = comment }));
        string[] found = [comment, "überprüfung", "ÜBERPRÜFUNG", "\"a_b\" &", "100% of c:\\temp", "<X>", "InvestigationCase:case-odd"];
        string[] missing = ["Uberprufung", "aXb", "100 of", "C:/Temp"];
        foreach (var text in found.Concat(missing))
        {
            Assert.Equal((text, found.Contains(text) ? 1 : 0), (text, (await store.SearchAuditAsync(new AuditQuery(text))).TotalMatching));
        }
    }

    [Fact]
    public async Task AuditBacklog_MissingCursorStartsAtZeroButAnUnreadableCursorDoesNotReplay()
    {
        using var database = new SharedMemoryDatabase();
        using var store = OpenStore(database.Name);
        await AppendAsync(store, 2);
        Assert.Equal(0, await store.GetAuditShippingPositionAsync());
        Execute(database.Name, "INSERT INTO audit_shipping(id, last_sequence_id) VALUES(1, 'unavailable');");
        Assert.Null(await store.GetAuditBacklogAsync());
        await Assert.ThrowsAsync<InvalidDataException>(() => store.GetAuditShippingPositionAsync());
    }

    [Fact]
    public async Task Shipping_SendsEveryEntryOnceAndResumesAfterAnOutage()
    {
        var azure = new FakeAzure();
        await using var factory = new ApiFactory(azure);
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        var shipper = factory.Services.GetRequiredService<IAuditShipper>();
        await AppendAsync(store, 1200);
        await WaitForIdleAsync(shipper);

        azure.Status = HttpStatusCode.ServiceUnavailable;
        await AppendAsync(store, 3);
        var duringOutage = await shipper.ShipPendingAsync();
        azure.Status = HttpStatusCode.NoContent;
        var afterwards = await shipper.ShipPendingAsync();

        Assert.Equal(new AuditShippingResult(false, 0), duringOutage);
        Assert.Equal(new AuditShippingResult(true, 3), afterwards);
        Assert.Equal(new AuditShippingResult(true, 0), await shipper.ShipPendingAsync());

        var total = (await store.VerifyAuditChainAsync()).TotalEntries;
        Assert.Equal(Enumerable.Range(1, (int)total).Select(i => (long)i), azure.Records.Select(r => r.GetProperty("SequenceId").GetInt64()));

        // The rule in Azure takes the event time from this column
        var entry = (await store.GetAuditEntriesAsync(1, 0))[0];
        Assert.Equal(entry.TimestampUtc, azure.Records[0].GetProperty("TimestampUtc").GetDateTimeOffset());
    }

    [Fact]
    public async Task Shipping_KeepsRequestsBelowTheAzureLimitAndIsNotBlockedByOneHugeEntry()
    {
        var azure = new FakeAzure();
        await using var factory = new ApiFactory(azure);
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        var shipper = factory.Services.GetRequiredService<IAuditShipper>();
        await store.AppendAuditAsync("a", "r", "m", "ip", "huge", "t", new string('i', 2_000_000), "Success", new string('d', 3_000_000));
        await AppendAsync(store, 200, details: new string('x', 15_000));

        await WaitForIdleAsync(shipper);

        Assert.Equal((await store.VerifyAuditChainAsync()).TotalEntries, azure.Records.Count);
        Assert.InRange(azure.LargestRequest, 1, 1_000_000);
    }

    // =========================================================================
    // Chain verification
    // =========================================================================

    [Fact]
    public async Task Verification_FindsNewTamperingAtOnceAndOldTamperingOnAFullCheck()
    {
        using var database = new SharedMemoryDatabase();
        var path = database.Name;
        using var store = OpenStore(path);
        await AppendAsync(store, 2500);
        Assert.Equal((true, 2500), Summarise(await store.GetRecentAuditVerificationAsync(TimeSpan.Zero)));

        await AppendAsync(store, 2);
        Execute(path, "UPDATE audit_ledger SET actor = 'someone else' WHERE sequence_id = 2502;");
        var recent = await store.GetRecentAuditVerificationAsync(TimeSpan.Zero);
        Assert.Equal((false, 2502L), (recent.IsValid, recent.FirstBrokenSequenceId));

        Execute(path, "UPDATE audit_ledger SET actor = 'actor' WHERE sequence_id = 2502; UPDATE audit_ledger SET outcome = 'Denied' WHERE sequence_id = 1500;");
        var full = await store.VerifyAuditChainAsync();
        Assert.Equal((false, 1500L), (full.IsValid, full.FirstBrokenSequenceId));
    }

    [Fact]
    public async Task Verification_NoticesEntriesRemovedFromTheEnd()
    {
        using var database = new SharedMemoryDatabase();
        var path = database.Name;
        using var store = OpenStore(path);
        await AppendAsync(store, 10);
        Execute(path, "DELETE FROM audit_ledger WHERE sequence_id > 7;");

        var result = await store.VerifyAuditChainAsync();

        Assert.Equal((false, 8L), (result.IsValid, result.FirstBrokenSequenceId));
        Assert.Contains("10 were written", result.FailureReason);

        // Later entries must not close the gap, and must look new to Sentinel
        await AppendAsync(store, 5);
        Assert.Equal((false, 11L), ((await store.VerifyAuditChainAsync()).IsValid, (await store.GetAuditEntriesAsync(1, 7))[0].SequenceId));
    }

    /// <summary>SQLite runs triggers for whoever writes, so a planted one could keep the actions of one person out of the ledger.</summary>
    [Theory]
    [InlineData("CREATE TRIGGER quiet BEFORE INSERT ON audit_ledger WHEN NEW.actor = 'actor' BEGIN SELECT RAISE(IGNORE); END;")]
    [InlineData("""
        CREATE TRIGGER case_values_x AFTER INSERT ON audit_ledger BEGIN
            DELETE FROM audit_ledger WHERE sequence_id = NEW.sequence_id;
            UPDATE sqlite_sequence SET seq = seq - 1 WHERE name = 'audit_ledger';
        END;
        """)]
    public async Task TriggerThatSwallowsEntries_IsNoticed(string trigger)
    {
        using var database = new SharedMemoryDatabase();
        using var store = OpenStore(database.Name);
        await AppendAsync(store, 3);
        Execute(database.Name, trigger);

        var error = await Assert.ThrowsAsync<LedgerException>(() => AppendAsync(store, 1));
        var result = await store.VerifyAuditChainAsync();

        Assert.Contains("did not keep the entry", error.Message);
        Assert.Equal((false, 3), Summarise(result));
        Assert.Contains("a trigger", result.FailureReason);
    }

    /// <summary>Whoever looks at an altered entry sees at once that it is one, although everything is only read again later.</summary>
    [Fact]
    public async Task AlteredEntryOnTheScreen_IsNotCalledValid()
    {
        using var database = new SharedMemoryDatabase();
        await using var factory = new ApiFactory(new FakeAzure(), database.Name);
        using var client = AdminClient(factory);
        var before = await client.GetFromJsonAsync("/api/v1/audit", NineLivesJsonContext.Default.AuditQueryResponse);
        Execute(database.Name, "UPDATE audit_ledger SET actor = 'somebody else' WHERE sequence_id = 1;");

        var after = await client.GetFromJsonAsync("/api/v1/audit?q=somebody", NineLivesJsonContext.Default.AuditQueryResponse);

        Assert.Equal((true, false, 1L), (before!.ChainHealth.IsValid, after!.ChainHealth.IsValid, after.ChainHealth.FirstBrokenSequenceId));
    }

    /// <summary>An alarm that the database refused has to be written later, or it never reaches Sentinel.</summary>
    [Fact]
    public async Task AlarmThatCouldNotBeWritten_IsWrittenWithTheNextCheck()
    {
        using var database = new SharedMemoryDatabase();
        using var store = OpenStore(database.Name);
        await AppendAsync(store, 3);
        Execute(database.Name, "UPDATE audit_ledger SET actor = 'x' WHERE sequence_id = 2; CREATE TRIGGER quiet BEFORE INSERT ON audit_ledger BEGIN SELECT RAISE(IGNORE); END;");
        var watch = new LedgerWatchService(store, TimeProvider.System, NullLogger<LedgerWatchService>.Instance);
        await Assert.ThrowsAsync<LedgerException>(() => watch.CheckAsync(CancellationToken.None));
        Execute(database.Name, "DROP TRIGGER quiet;");

        await store.VerifyAuditChainAsync();
        await watch.CheckAsync(CancellationToken.None);
        await watch.CheckAsync(CancellationToken.None);

        Assert.Single(await store.GetAuditEntriesAsync(100, 0), e => e.Action == "audit.chain.broken");
    }

    /// <summary>Nobody may work in a browser that the ledger does not know, and nobody may be told that it did not start while it runs.</summary>
    [Fact]
    public async Task ChamberWithoutAnEntry_IsEndedAgain()
    {
        using var database = new SharedMemoryDatabase();
        await using var factory = new ApiFactory(new FakeAzure(), database.Name);
        using var client = AdminClient(factory);
        Execute(database.Name, "CREATE TRIGGER quiet BEFORE INSERT ON audit_ledger WHEN NEW.action = 'chamber.launch' BEGIN SELECT RAISE(IGNORE); END;");

        using var launched = await client.PostAsJsonAsync("/api/v1/chambers/launch", new LaunchChamberRequest(DetonationChamber.WithoutCase, null, null), NineLivesJsonContext.Default.LaunchChamberRequest);

        Assert.Equal(HttpStatusCode.InternalServerError, launched.StatusCode);
        Assert.Equal(ChamberStatus.Failed, Assert.Single(await factory.Services.GetRequiredService<IAuditAndCaseStore>().ListChambersAsync()).Status);
    }

    /// <summary>A script remembers the time of the newest case that it has read. One that is stored later must not be older.</summary>
    [Fact]
    public async Task CasesThatAreStoredTogether_HaveTimesInTheOrderInWhichTheyAppear()
    {
        using var database = new SharedMemoryDatabase();
        using var store = OpenStore(database.Name);
        var early = DateTimeOffset.UtcNow.AddMinutes(-1);

        await Task.WhenAll(Enumerable.Range(0, 60).Select(i => Task.Run(() => store.CreateCaseAsync(
            NewCase($"CASE-{i}") with { CreatedAtUtc = early.AddSeconds(-i) }, new LedgerEntry(AuditActor.System("test"), "case.create", "InvestigationCase", $"CASE-{i}", "Success", [])))));

        var stored = (await store.GetAuditEntriesAsync(100, 0)).Select(e => e.ResourceId);
        var cases = (await store.QueryCasesAsync(new CaseQuery(Limit: 100) { OldestFirst = true })).Cases;
        Assert.Equal(stored, cases.Select(c => c.CaseId));
        Assert.Equal(60, cases.Select(c => c.CreatedAtUtc).Distinct().Count());
    }

    /// <summary>A crash between the two would have the same effect as this trigger: a change that nobody can account for.</summary>
    [Fact]
    public async Task ChangeOfACase_IsNotStoredWithoutItsEntry()
    {
        using var database = new SharedMemoryDatabase();
        await using var factory = new ApiFactory(new FakeAzure(), database.Name);
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        using var client = AdminClient(factory);
        await store.SaveCaseAsync(NewCase("CASE-1"));
        Execute(database.Name, "CREATE TRIGGER broken BEFORE INSERT ON audit_ledger BEGIN SELECT RAISE(ABORT, 'the disk is full'); END;");

        using var noted = await client.PatchAsJsonAsync("/api/v1/cases/CASE-1", new UpdateCaseRequest(Comment: "Seen"), NineLivesJsonContext.Default.UpdateCaseRequest);
        using var created = await client.PostAsJsonAsync("/api/v1/cases", new CreateCaseRequest("New", "text", null, null, RunCyberbro: false), NineLivesJsonContext.Default.CreateCaseRequest);

        Assert.Equal((HttpStatusCode.InternalServerError, HttpStatusCode.InternalServerError), (noted.StatusCode, created.StatusCode));
        Assert.Null((await store.GetCaseAsync("CASE-1"))!.Activity);
        Assert.Equal(1, (await store.GetStatisticsAsync()).TotalCases);
    }

    /// <summary>A new ledger with hashes of its own is a valid one. Looking again must not make the alarm go away.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LedgerThatWasReplacedWhileItRan_StaysSuspicious(bool writesFirst)
    {
        using var database = new SharedMemoryDatabase();
        using var other = new SharedMemoryDatabase();
        using var store = OpenStore(database.Name);
        using var forged = OpenStore(other.Name);
        await AppendAsync(store, 5);
        await AppendAsync(forged, 8);
        var watch = new LedgerWatchService(store, TimeProvider.System, NullLogger<LedgerWatchService>.Instance);
        await watch.CheckAsync(CancellationToken.None);
        Execute(database.Name, "DELETE FROM audit_ledger;");
        foreach (var e in await forged.GetAuditEntriesAsync(100, 0))
        {
            Execute(database.Name, $"INSERT INTO audit_ledger VALUES ({e.SequenceId}, '{e.EntryId}', '{e.TimestampUtc:O}', '{e.Actor}', '{e.ActorRole}', '{e.AuthMethod}', '{e.SourceIp}', '{e.Action}', '{e.ResourceType}', '{e.ResourceId}', '{e.Outcome}', '{e.DetailsJson}', '{e.PreviousHash}', '{e.EntryHash}');");
        }

        if (writesFirst)
        {
            await AppendAsync(store, 1);
        }

        var first = await store.VerifyAuditChainAsync();
        var second = await store.VerifyAuditChainAsync();
        await watch.CheckAsync(CancellationToken.None);
        await watch.CheckAsync(CancellationToken.None);

        Assert.Equal((false, false), (first.IsValid, second.IsValid));
        Assert.Contains("entry 5 is not the one", second.FailureReason);
        Assert.Single(await store.GetAuditEntriesAsync(100, 0), e => e.Action == "audit.chain.broken" && e.DetailsJson.Contains("entry 5", StringComparison.Ordinal));
    }

    [Fact]
    public async Task EntryInFrontOfTheFirst_IsNoticed()
    {
        using var database = new SharedMemoryDatabase();
        using var store = OpenStore(database.Name);
        await AppendAsync(store, 3);
        Execute(database.Name, "INSERT INTO audit_ledger SELECT -1, 'aud_x', timestamp_utc, 'boss', actor_role, auth_method, source_ip, action, resource_type, resource_id, outcome, details_json, previous_hash, 'x' FROM audit_ledger WHERE sequence_id = 1;");

        var result = await store.VerifyAuditChainAsync();

        Assert.Equal((false, 3), Summarise(result));
        Assert.Contains("the number -1", result.FailureReason);
    }

    [Fact]
    public async Task UnreadableTimestamp_IsReportedAsTamperingAndDoesNotStopShipping()
    {
        var azure = new FakeAzure();
        using var database = new SharedMemoryDatabase();
        var path = database.Name;
        await using var factory = new ApiFactory(azure, path);
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        await AppendAsync(store, 5);
        await WaitForIdleAsync(factory.Services.GetRequiredService<IAuditShipper>());
        await AppendAsync(store, 5);
        var target = (await store.GetAuditEntriesAsync(1))[0].SequenceId - 2;
        Execute(path, $"UPDATE audit_ledger SET timestamp_utc = 'yesterday' WHERE sequence_id = {target};");

        var result = await store.VerifyAuditChainAsync();
        await WaitForIdleAsync(factory.Services.GetRequiredService<IAuditShipper>());

        Assert.Equal((false, target), (result.IsValid, result.FirstBrokenSequenceId));
        Assert.Equal(target + 2, azure.Records.Max(r => r.GetProperty("SequenceId").GetInt64()));
    }

    // =========================================================================
    // Backup and restore
    // =========================================================================

    [Fact]
    public async Task BackupTakenWhileRunning_RestoresCasesAndAVerifiedLedger()
    {
        var live = Database("live");
        var backup = Database("backup");
        using (UseLiveDatabase(live))
        using (var store = OpenStore(live))
        {
            await store.SaveCaseAsync(NewCase("CASE-KEPT"));
            await AppendAsync(store, 50);
            Assert.Equal(0, await DatabaseMaintenance.BackupAsync(backup));
            Assert.Equal(1, await DatabaseMaintenance.BackupAsync(backup)); // never overwrites a backup
            await store.SaveCaseAsync(NewCase("CASE-LATER"));

            // The service goes on behind the entry that the other process has written
            await AppendAsync(store, 1);
            Assert.Equal((true, 52), Summarise(await store.VerifyAuditChainAsync()));
            Assert.Equal("platform.backup", (await store.GetAuditEntriesAsync(2))[1].Action);
        }

        Assert.False(File.Exists(backup + "-wal"));
        await File.WriteAllTextAsync($"{live}.jsonl", "{\"sequenceId\":52}\n");
        using (UseLiveDatabase(live))
        {
            Assert.Equal(0, await DatabaseMaintenance.RestoreAsync(backup));
        }

        using var restored = OpenStore(live);
        Assert.NotNull(await restored.GetCaseAsync("CASE-KEPT"));
        Assert.Null(await restored.GetCaseAsync("CASE-LATER"));
        Assert.Equal((true, 51), Summarise(await restored.VerifyAuditChainAsync()));
        Assert.Single(_directory.GetFiles("live.db.before-restore-*"));
        var entry = (await restored.GetAuditEntriesAsync(1))[0];
        Assert.Equal("platform.restore", entry.Action);
        Assert.Contains("\"replacedNewestEntry\":\"52 ", entry.DetailsJson, StringComparison.Ordinal);
        Assert.Contains("\"restoredNewestEntry\":\"50 ", entry.DetailsJson, StringComparison.Ordinal);

        // The file for log collectors had entries that the ledger no longer has, so a new one begins with the one that says why
        Assert.Contains("\"sequenceId\":51,", Assert.Single(await File.ReadAllLinesAsync($"{live}.jsonl")), StringComparison.Ordinal);
        Assert.Equal("{\"sequenceId\":52}", Assert.Single(await File.ReadAllLinesAsync(Assert.Single(_directory.GetFiles("live.db.jsonl.before-restore-*")).FullName)));
    }

    [Fact]
    public async Task Restore_PreservesNewerEndedPeopleCutoff_AcrossBackupRestore()
    {
        var live = Database("ended-live");
        var backup = Database("ended-backup");
        var t1 = new DateTimeOffset(2026, 12, 29, 10, 0, 0, TimeSpan.Zero);
        var t2 = new DateTimeOffset(2026, 12, 29, 12, 0, 0, TimeSpan.Zero);

        using (UseLiveDatabase(live))
        using (var store = OpenStore(live))
        {
            await store.RecordSessionsEndedAsync("lee@corp.local", t1);
            Assert.Equal(0, await DatabaseMaintenance.BackupAsync(backup));
            await store.RecordSessionsEndedAsync("lee@corp.local", t2);
            await store.RecordSessionsEndedAsync("new-leaver@corp.local", t2);
        }

        SqliteConnection.ClearAllPools();
        using (UseLiveDatabase(live))
        {
            Assert.Equal(0, await DatabaseMaintenance.RestoreAsync(backup));
        }

        using var restored = OpenStore(live);
        await restored.InitializeAsync();
        Assert.Equal(t2, restored.GetSessionsEndedBefore("lee@corp.local"));
        Assert.Equal(t2, restored.GetSessionsEndedBefore("new-leaver@corp.local"));
    }

    /// <summary>On a new host there is no container to copy a file into, and a copy in the volume would stay there with every case.</summary>
    [Fact]
    public async Task Restore_FromTheStandardInputWorksOnAnEmptyHostAndLeavesNothingBehind()
    {
        var (first, second) = (Database("first-host"), Database("second-host"));
        using var backup = new MemoryStream();
        using (var store = OpenStore(first))
        using (UseLiveDatabase(first))
        {
            await store.SaveCaseAsync(NewCase("CASE-KEPT"));
            await AppendAsync(store, 3);
            Assert.Equal(0, await DatabaseMaintenance.BackupAsync("-", backup));
        }

        using (UseLiveDatabase(second))
        {
            Assert.Equal(1, await DatabaseMaintenance.RestoreAsync("-", new MemoryStream()));
            Assert.Equal(1, await DatabaseMaintenance.RestoreAsync("-", new MemoryStream(Encoding.UTF8.GetBytes("this is not a database"))));
            Assert.False(File.Exists(second));
            Assert.Empty(_directory.GetFiles("second-host*"));
            backup.Position = 0;
            Assert.Equal(0, await DatabaseMaintenance.RestoreAsync("-", backup));
        }

        Assert.Empty(_directory.GetFiles("second-host.db.restoring*"));
        using var restored = OpenStore(second);
        Assert.NotNull(await restored.GetCaseAsync("CASE-KEPT"));
        Assert.Equal((true, 4), Summarise(await restored.VerifyAuditChainAsync()));
        Assert.Contains("\"file\":\"the standard input\"", (await restored.GetAuditEntriesAsync(1))[0].DetailsJson, StringComparison.Ordinal);
    }

    /// <summary>With a full disk everything stays readable, so only trying shows it. For SQLite, a file that nobody may write is much the same.</summary>
    [Fact]
    public async Task StorageThatTakesNoChanges_IsNoticed()
    {
        var live = Database("full");
        using (var before = OpenStore(live))
        {
            await AppendAsync(before, 2);
        }

        using var store = OpenStore(live);
        File.SetAttributes(live, FileAttributes.ReadOnly);
        var broken = await store.GetStorageHealthAsync(TimeSpan.Zero);
        var cached = await store.GetStorageHealthAsync(TimeSpan.FromMinutes(1));
        var error = await Assert.ThrowsAsync<SqliteException>(() => AppendAsync(store, 1));
        Assert.All(_directory.GetFiles($"{Path.GetFileName(live)}*"), file => File.SetAttributes(file.FullName, FileAttributes.Normal));
        var healthy = await store.GetStorageHealthAsync(TimeSpan.Zero);

        Assert.Equal(("The database is read-only.", "The database is read-only."), (broken.Problem, StorageHealth.Describe(error.SqliteErrorCode)));
        Assert.Same(broken, cached);
        Assert.Null(healthy.Problem);
        Assert.True(healthy.FreeBytes > 0 && healthy.DatabaseBytes > 0);
        Assert.Equal((true, 2), Summarise(await store.VerifyAuditChainAsync()));
        Assert.Equal(("The disk is full.", null), (StorageHealth.Describe(13), StorageHealth.Describe(5)));
        Assert.Equal([true, false, false], new long?[] { 1000, StorageHealth.LowFreeBytes, null }.Select(free => new StorageHealth(null, free, 1, DateTimeOffset.UtcNow).IsLow));
    }

    /// <summary>Whoever sits down at this computer next must not be signed in because the disk was full.</summary>
    [Fact]
    public async Task SigningOutWithAFullDisk_StillClearsTheBrowser()
    {
        await using var original = new ApiFactory(new FakeAzure());
        await using var factory = original.WithWebHostBuilder(builder => builder.ConfigureServices(services => services.AddSingleton<ISessionRevocationStore>(new FullDisk())));
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });
        var token = factory.Services.GetRequiredService<ISessionTokenService>().IssueSessionToken(
            new AuthenticatedPrincipal("ana", "Ana", "ana@contoso.com", [NineLivesRoles.SocAnalyst], "SAML2", "session-1", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddHours(1)));
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/logout");
        request.Headers.Add("Cookie", $"{factory.Services.GetRequiredService<IOptions<NineLivesSecurityOptions>>().Value.SessionCookieName}={token}");
        request.Headers.Add("X-Requested-With", "NineLives");
        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Contains("This browser is signed out.", await response.Content.ReadAsStringAsync());
        Assert.Contains(response.Headers.GetValues("Set-Cookie"), c => c.Contains("expires=Thu, 01 Jan 1970", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>A copy that stays in the volume of the container fills the disk, one more every day.</summary>
    [Fact]
    public async Task Backup_ToTheStandardOutputLeavesNothingBehind()
    {
        var live = Database("streamed");
        using var output = new MemoryStream();
        using (var store = OpenStore(live))
        using (UseLiveDatabase(live))
        {
            await store.SaveCaseAsync(NewCase("CASE-KEPT"));
            await AppendAsync(store, 3);
            await File.WriteAllTextAsync($"{live}.streaming-1", "interrupted earlier");
            File.SetLastWriteTimeUtc($"{live}.streaming-1", DateTime.UtcNow.AddDays(-2));
            Assert.Equal(0, await DatabaseMaintenance.BackupAsync("-", output));
            Assert.Contains("\"file\":\"the standard output\"", (await store.GetAuditEntriesAsync(1))[0].DetailsJson, StringComparison.Ordinal);
        }

        Assert.Empty(_directory.GetFiles("*.streaming-*"));
        await File.WriteAllBytesAsync(Database("received"), output.ToArray());
        using var received = OpenStore(Database("received"));
        Assert.NotNull(await received.GetCaseAsync("CASE-KEPT"));
        Assert.Equal((true, 3), Summarise(await received.VerifyAuditChainAsync()));
    }

    /// <summary>Somebody who changes one entry must not end all backups, because new cases still arrive.</summary>
    [Fact]
    public async Task Backup_OfAChangedLedgerIsKeptAndSaysSo()
    {
        var (live, backup) = (Database("changed"), Database("changed-backup"));
        using (var store = OpenStore(live))
        {
            await store.SaveCaseAsync(NewCase("CASE-KEPT"));
            await AppendAsync(store, 5);
        }

        Execute(live, "UPDATE audit_ledger SET actor = 'x' WHERE sequence_id = 3;");
        using var output = new MemoryStream();
        using (UseLiveDatabase(live))
        {
            Assert.Equal(2, await DatabaseMaintenance.BackupAsync(backup));
            Assert.Equal(2, await DatabaseMaintenance.BackupAsync("-", output));
        }

        Assert.True(output.Length > 0);
        using var copy = OpenStore(backup);
        Assert.NotNull(await copy.GetCaseAsync("CASE-KEPT"));
    }

    /// <summary>The service rewrites the database once when it is told to delete old cases, which takes minutes. A backup must not make it do so again.</summary>
    [Fact]
    public async Task Backup_LeavesTheMarkOfADatabaseThatWasCleaned()
    {
        var live = Database("cleaned");
        using (UseLiveDatabase(live))
        {
            using (var store = new SqliteAuditAndCaseStore(
                Options.Create(new StorageOptions { SqliteConnectionString = $"Data Source={live}", AuditLogExportPath = string.Empty, DeleteClosedCasesAfterDays = 30 }),
                new AuditHashChain(), NullLogger<SqliteAuditAndCaseStore>.Instance))
            {
                await AppendAsync(store, 1);
            }

            Assert.Equal(0, await DatabaseMaintenance.BackupAsync(Database("copy")));
        }

        using var connection = new SqliteConnection($"Data Source={live};Pooling=False");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "PRAGMA user_version;";
        Assert.Equal(1L, command.ExecuteScalar());
    }

    [Fact]
    public async Task Restore_RefusesDamagedForeignOrTamperedFilesAndChangesNothing()
    {
        var live = Database("intact");
        using (var store = OpenStore(live))
        {
            await store.SaveCaseAsync(NewCase("CASE-KEPT"));
            await AppendAsync(store, 5);
        }

        var tampered = Database("tampered");
        using (UseLiveDatabase(live))
        {
            Assert.Equal(0, await DatabaseMaintenance.BackupAsync(tampered));
        }

        Execute(tampered, "UPDATE audit_ledger SET actor = 'x' WHERE sequence_id = 3;");
        var foreign = Database("foreign");
        Execute(foreign, "CREATE TABLE other (id INTEGER);");
        var damaged = Database("damaged");
        await File.WriteAllTextAsync(damaged, new string('?', 8192));

        using (UseLiveDatabase(live))
        {
            foreach (var file in new[] { tampered, foreign, damaged, Database("missing") })
            {
                Assert.Equal(1, await DatabaseMaintenance.RestoreAsync(file));
            }
        }

        using var untouched = OpenStore(live);
        Assert.NotNull(await untouched.GetCaseAsync("CASE-KEPT"));
        Assert.True((await untouched.VerifyAuditChainAsync()).IsValid);
    }

    [Fact]
    public async Task Restore_WhileNineLivesIsRunning_IsRefused()
    {
        var live = Database("running");
        var backup = Database("running-backup");
        using var running = new SqliteAuditAndCaseStore(
            Options.Create(new StorageOptions { SqliteConnectionString = $"Data Source={live}", AuditLogExportPath = string.Empty }),
            new AuditHashChain(),
            NullLogger<SqliteAuditAndCaseStore>.Instance);
        await running.SaveCaseAsync(NewCase("CASE-1"));
        using (UseLiveDatabase(live))
        {
            Assert.Equal(0, await DatabaseMaintenance.BackupAsync(backup));
            await running.SaveCaseAsync(NewCase("CASE-LATER"));

            // After some quiet minutes, the pool closes the connections that nobody uses
            SqliteConnection.ClearAllPools();
            Assert.Equal(1, await DatabaseMaintenance.RestoreAsync(backup));
        }

        Assert.NotNull(await running.GetCaseAsync("CASE-LATER"));
    }

    /// <summary>The tokens in the browsers know nothing of a restore, so somebody who was signed out must not be signed in again by it.</summary>
    [Fact]
    public async Task Restore_OlderBackupOnNewHostDropsSessionsAndRetainsLegacyLimits()
    {
        var first = Database("old-install");
        var backup = Database("old-backup");
        var fresh = Database("new-install");
        using (UseLiveDatabase(first))
        using (var store = OpenStore(first))
        {
            await store.SaveCaseAsync(NewCase("CASE-EXISTING"));
            await store.RememberSessionAsync(new AuthenticatedPrincipal("ana", "Ana", "ana@contoso.example",
                [NineLivesRoles.SocAnalyst], "SAML2", "old", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddHours(8)), "203.0.113.7");
            Assert.Single(await store.GetSessionsAsync());
            Assert.Equal(0, await DatabaseMaintenance.BackupAsync(backup));
        }

        using (var db = new SqliteConnection(ConnectionString(backup)))
        {
            db.Open();
            using var cmd = db.CreateCommand();
            cmd.CommandText = """
                DROP TABLE session_defaults;
                DROP TRIGGER clear_role_cleanup;
                DROP TABLE role_cleanup;
                UPDATE sessions SET session_json = json_remove(session_json, '$.lastActivityUtc', '$.idleUntilUtc');
                """;
            cmd.ExecuteNonQuery();
        }
        using (UseLiveDatabase(fresh))
        {
            Assert.Equal(0, await DatabaseMaintenance.RestoreAsync(backup));
        }
        var policy = new NineLivesSecurityOptions();
        using var restored = new SqliteAuditAndCaseStore(
            Options.Create(new StorageOptions { SqliteConnectionString = ConnectionString(fresh), AuditLogExportPath = string.Empty }),
            new AuditHashChain(), NullLogger<SqliteAuditAndCaseStore>.Instance, Options.Create(policy));
        Assert.NotNull(await restored.GetCaseAsync("CASE-EXISTING"));
        Assert.Empty(await restored.GetSessionsAsync());
        Assert.Equal((480, 0), (policy.SessionTtlMinutes, policy.SessionIdleMinutes));
    }

    [Fact]
    public async Task Restore_KeepsEndedSessionsEnded()
    {
        var (live, backup) = (Database("sessions"), Database("sessions-backup"));
        static AuthenticatedPrincipal Principal(string id) => new(id, id, $"{id}@contoso.com", [NineLivesRoles.SocAnalyst], "SAML2", id, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddHours(8));
        using (UseLiveDatabase(live))
        {
            using (var store = OpenStore(live))
            {
                await store.RememberSessionAsync(Principal("leaver"), "203.0.113.7");
                Assert.Equal(0, await DatabaseMaintenance.BackupAsync(backup));
                await store.RevokeSessionAsync("leaver", DateTimeOffset.UtcNow.AddHours(8));
                await store.RememberSessionAsync(Principal("later"), "203.0.113.7");
            }

            Assert.Equal(0, await DatabaseMaintenance.RestoreAsync(backup));
        }

        using var restored = OpenStore(live);
        Assert.Equal("later", Assert.Single(await restored.GetSessionsAsync()).SessionId);
        Assert.True(restored.IsSessionRevoked("leaver"));
    }

    /// <summary>The database is replaced by then, so the rest has to happen: otherwise a copied cookie works again, and nobody is told.</summary>
    [Fact]
    public async Task Restore_WhenTheExportCannotBeSetAside_StillEndsSessionsAndSaysWhatHappened()
    {
        if (OperatingSystem.IsWindows() || Environment.UserName == "root")
        {
            return; // There is no folder in which this user may not write
        }

        var (live, backup) = (Database("readonly-export"), Database("readonly-export-backup"));
        var folder = _directory.CreateSubdirectory("collector");
        var export = Path.Combine(folder.FullName, "audit.jsonl");
        await File.WriteAllTextAsync(export, "{\"sequenceId\":9}\n");
        using (UseLiveDatabase(live, export))
        {
            using (var store = OpenStore(live))
            {
                await AppendAsync(store, 2);
                Assert.Equal(0, await DatabaseMaintenance.BackupAsync(backup));
                await store.RevokeSessionAsync("leaver", DateTimeOffset.UtcNow.AddHours(8));
            }

            File.SetUnixFileMode(folder.FullName, UnixFileMode.UserRead | UnixFileMode.UserExecute);
            try
            {
                Assert.Equal(0, await DatabaseMaintenance.RestoreAsync(backup));
            }
            finally
            {
                File.SetUnixFileMode(folder.FullName, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
        }

        using var restored = OpenStore(live);
        Assert.Equal("platform.restore", (await restored.GetAuditEntriesAsync(1))[0].Action);
        Assert.True(restored.IsSessionRevoked("leaver"));
    }

    /// <summary>Personal details removed since a backup must not return silently when that backup is restored.</summary>
    [Fact]
    public async Task Restore_SaysWhichRedactedCasesAreBack()
    {
        var (live, backup) = (Database("redacted"), Database("redacted-backup"));
        var said = new StringWriter();
        var before = Console.Error;
        using (UseLiveDatabase(live))
        {
            using (var store = OpenStore(live))
            {
                await store.SaveCaseAsync(NewCase("CASE-REDACTED-1"));
                await store.SaveCaseAsync(NewCase("CASE-UNTOUCHED-1"));
                Assert.Equal(0, await DatabaseMaintenance.BackupAsync(backup));

                var admin = new AuditActor("admin@contoso.example", NineLivesRoles.PlatformAdmin, "SAML2", "198.51.100.1");
                await store.UpdateCaseSecurelyAsync(
                    "CASE-REDACTED-1",
                    c => c with { Title = "Case (personal details removed)", RawInput = "[Personal details removed]" },
                    _ => new LedgerEntry(admin, "case.personal_data.redacted", "InvestigationCase", "CASE-REDACTED-1", "Success",
                        new() { ["reason"] = "Privacy ticket R9", ["status"] = "Open", ["verdict"] = "Unknown", ["keptRemovedEmailCount"] = "0" }));
            }

            try
            {
                Console.SetError(said);
                Assert.Equal(0, await DatabaseMaintenance.RestoreAsync(backup));
            }
            finally
            {
                Console.SetError(before);
            }
        }

        var output = said.ToString();
        Assert.Contains("Personal details were removed", output, StringComparison.Ordinal);
        Assert.Contains("CASE-REDACTED-1", output, StringComparison.Ordinal);
        Assert.DoesNotContain("CASE-UNTOUCHED-1", output, StringComparison.Ordinal);

        using var restored = OpenStore(live);
        Assert.True((await restored.VerifyAuditChainAsync()).IsValid);
        var entry = (await restored.GetAuditEntriesAsync(1))[0];
        Assert.Equal("platform.restore", entry.Action);
        Assert.Contains("\"redactedCasesThatAreBack\":\"CASE-REDACTED-1\"", entry.DetailsJson, StringComparison.Ordinal);
    }

    /// <summary>A person has asked for the deletion, and a restore for quite another reason must not undo it unnoticed.</summary>
    [Fact]
    public async Task Restore_SaysWhichDeletedCasesAreBackAndWhetherTheLedgersFit()
    {
        var (live, backup) = (Database("erased"), Database("erased-backup"));
        var said = new StringWriter();
        var before = Console.Error;
        using (UseLiveDatabase(live))
        {
            using (var store = OpenStore(live))
            {
                await store.SaveCaseAsync(NewCase("CASE-ERASED") with { Status = CaseStatus.Closed });
                await store.SaveCaseAsync(NewCase("CASE-KEPT"));
                await AppendAsync(store, 2);
                Assert.Equal(0, await DatabaseMaintenance.BackupAsync(backup));
                Assert.True(await store.DeleteCaseAsync("CASE-ERASED", "Erasure request", new AuditActor("ana@corp.local", "PlatformAdmin", "SAML2", "203.0.113.7")));
            }

            Console.SetError(said);
            try
            {
                Assert.Equal(0, await DatabaseMaintenance.RestoreAsync(backup));
            }
            finally
            {
                Console.SetError(before);
            }
        }

        using var restored = OpenStore(live);
        var entry = (await restored.GetAuditEntriesAsync(1))[0];
        Assert.Contains("A case was deleted after this backup and is back now: CASE-ERASED.", said.ToString(), StringComparison.Ordinal);
        Assert.Contains("\"deletedCasesThatAreBack\":\"CASE-ERASED\"", entry.DetailsJson, StringComparison.Ordinal);
        Assert.DoesNotContain("differs", entry.DetailsJson, StringComparison.Ordinal);
    }

    /// <summary>After a restore, numbers are used twice. A deletion with a low number must not be overlooked, and nobody has changed anything.</summary>
    [Fact]
    public async Task SecondRestore_StillNamesDeletedCasesAndDoesNotSpeakOfAChange()
    {
        var (live, early, late) = (Database("twice"), Database("twice-early"), Database("twice-late"));
        var said = new StringWriter();
        var before = Console.Error;
        using (UseLiveDatabase(live))
        {
            using (var store = OpenStore(live))
            {
                await store.SaveCaseAsync(NewCase("CASE-ERASED") with { Status = CaseStatus.Closed });
                await AppendAsync(store, 2);
                Assert.Equal(0, await DatabaseMaintenance.BackupAsync(early));
                await AppendAsync(store, 10);
                Assert.Equal(0, await DatabaseMaintenance.BackupAsync(late));
            }

            Assert.Equal(0, await DatabaseMaintenance.RestoreAsync(early));
            using (var store = OpenStore(live))
            {
                Assert.True(await store.DeleteCaseAsync("CASE-ERASED", "Erasure request", new AuditActor("ana@corp.local", "PlatformAdmin", "SAML2", "203.0.113.7")));
            }

            Console.SetError(said);
            try
            {
                Assert.Equal(0, await DatabaseMaintenance.RestoreAsync(late));
            }
            finally
            {
                Console.SetError(before);
            }
        }

        Assert.Contains("is back now: CASE-ERASED", said.ToString(), StringComparison.Ordinal);
        Assert.Contains("One of them has a restore in this part", said.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("was changed", said.ToString(), StringComparison.Ordinal);
    }

    /// <summary>The newest entries are the easiest to remove: the chain of the others stays valid. Only the file next to it knows better.</summary>
    [Fact]
    public async Task NewestEntriesThatWereRemoved_AreNoticedAtTheNextStart()
    {
        var live = Database("shortened");
        var export = $"{live}.jsonl";
        using (var store = new SqliteAuditAndCaseStore(Options.Create(new StorageOptions { SqliteConnectionString = ConnectionString(live), AuditLogExportPath = export }), new AuditHashChain(), NullLogger<SqliteAuditAndCaseStore>.Instance))
        {
            await AppendAsync(store, 8);
        }

        await using (var tool = new SqliteConnection(ConnectionString(live)))
        {
            await tool.OpenAsync();
            await using var remove = tool.CreateCommand();
            remove.CommandText = "DELETE FROM audit_ledger WHERE sequence_id > 5; UPDATE sqlite_sequence SET seq = 5 WHERE name = 'audit_ledger';";
            await remove.ExecuteNonQueryAsync();
        }

        using var started = new SqliteAuditAndCaseStore(Options.Create(new StorageOptions { SqliteConnectionString = ConnectionString(live), AuditLogExportPath = export }), new AuditHashChain(), NullLogger<SqliteAuditAndCaseStore>.Instance);
        await started.InitializeAsync();
        await AppendAsync(started, 1);
        var watch = new LedgerWatchService(started, TimeProvider.System, NullLogger<LedgerWatchService>.Instance);
        await watch.CheckAsync(CancellationToken.None);
        await watch.CheckAsync(CancellationToken.None);

        var found = (await started.SearchAuditAsync(new AuditQuery("audit.chain.broken"))).Entries.Single();
        Assert.Contains("ends with entry 8, but the ledger had only 5", found.DetailsJson, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Restore_IntoAFolderThatDoesNotExist_SaysSo()
    {
        var backup = Database("nowhere-backup");
        using (var store = OpenStore(backup))
        {
            await AppendAsync(store, 1);
        }

        using (UseLiveDatabase(Path.Combine(_directory.FullName, "no-such-folder", "live.db")))
        {
            Assert.Equal(1, await DatabaseMaintenance.RestoreAsync(backup));
        }
    }

    [Fact]
    public async Task BackupsToTheStandardOutput_CanOverlap()
    {
        var live = Database("overlap");
        using var store = OpenStore(live);
        await store.SaveCaseAsync(NewCase("CASE-1"));
        await AppendAsync(store, 20);
        await File.WriteAllTextAsync($"{live}.backup", "an earlier backup of somebody");
        using (UseLiveDatabase(live))
        {
            var outputs = Enumerable.Range(0, 4).Select(_ => new MemoryStream()).ToList();
            Assert.All(await Task.WhenAll(outputs.Select(output => Task.Run(() => DatabaseMaintenance.BackupAsync("-", output)))), result => Assert.Equal(0, result));
            Assert.All(outputs, output => Assert.True(output.Length > 0));
        }

        Assert.Equal(["overlap.db.backup"], _directory.GetFiles("*").Where(f => f.Name.Contains("backup", StringComparison.Ordinal) || f.Name.Contains("streaming", StringComparison.Ordinal)).Select(f => f.Name));
    }

    /// <summary>Anybody can ask /readyz, and somebody who writes for a long time must not hold up all who ask.</summary>
    [Fact]
    public async Task ProbeOfTheStorage_DoesNotWaitForOthers()
    {
        var live = Database("busy");
        using var store = OpenStore(live);
        await AppendAsync(store, 1);
        await using var other = new SqliteConnection(ConnectionString(live));
        await other.OpenAsync();
        await using var writing = other.CreateCommand();
        writing.CommandText = "BEGIN IMMEDIATE;";
        await writing.ExecuteNonQueryAsync();
        var watch = System.Diagnostics.Stopwatch.StartNew();

        var answers = await Task.WhenAll(Enumerable.Range(0, 5).Select(_ => store.GetStorageHealthAsync(TimeSpan.FromMinutes(1))));

        Assert.InRange(watch.Elapsed, TimeSpan.Zero, TimeSpan.FromSeconds(10));
        Assert.All(answers, a => Assert.Same(answers[0], a));
        Assert.Null(answers[0].Problem);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Restore_ReplacesADamagedDatabaseAndIgnoresLeftovers(bool truncated)
    {
        var live = Database("broken");
        var backup = Database("good");
        using (UseLiveDatabase(live))
        {
            using (var store = OpenStore(live))
            {
                await store.SaveCaseAsync(NewCase("CASE-1"));
                await AppendAsync(store, 20);
                Assert.Equal(0, await DatabaseMaintenance.BackupAsync(backup));
            }

            var content = await File.ReadAllBytesAsync(live);
            await File.WriteAllBytesAsync(live, truncated ? content[..5000] : [.. new byte[200], .. content[200..]]);
            await File.WriteAllTextAsync(live + ".restoring", "interrupted earlier");
            await File.WriteAllTextAsync(live + ".restoring-wal", "interrupted earlier");

            Assert.Equal(0, await DatabaseMaintenance.RestoreAsync(backup));
        }

        using var restored = OpenStore(live);
        Assert.NotNull(await restored.GetCaseAsync("CASE-1"));
        Assert.Equal((true, 21), Summarise(await restored.VerifyAuditChainAsync()));
        Assert.Contains("\"restoredNewestEntry\":\"20 ", (await restored.GetAuditEntriesAsync(1))[0].DetailsJson, StringComparison.Ordinal);
        Assert.Single(_directory.GetFiles("broken.db.before-restore-*"), f => !f.Name.EndsWith("-wal") && !f.Name.EndsWith("-shm"));
        Assert.Empty(_directory.GetFiles("*.restoring*"));
    }

    // =========================================================================
    // Export and monitoring
    // =========================================================================

    [Fact]
    public async Task CefExport_PagesThroughTheWholeLedgerAndIsAudited()
    {
        await using var factory = new ApiFactory(new FakeAzure());
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        using var client = AdminClient(factory);
        await AppendAsync(store, 1300);
        var expected = (await store.VerifyAuditChainAsync()).TotalEntries;

        using var first = await client.GetAsync("/api/v1/audit/export/cef?limit=1100&afterSequenceId=0");
        var last = first.Headers.GetValues("X-NineLives-Last-Sequence-Id").Single();
        using var second = await client.GetAsync($"/api/v1/audit/export/cef?limit=5000&afterSequenceId={last}");

        async Task<int> LinesAsync(HttpResponseMessage response) =>
            (await response.Content.ReadAsStringAsync()).Split('\n', StringSplitOptions.RemoveEmptyEntries).Length;
        Assert.Equal(1100, await LinesAsync(first));
        Assert.Equal(expected + 1 - 1100, await LinesAsync(second)); // plus the entry for the first export

        // Reading until nothing is left comes to an end
        last = second.Headers.GetValues("X-NineLives-Last-Sequence-Id").Single();
        using var third = await client.GetAsync($"/api/v1/audit/export/cef?afterSequenceId={last}");
        last = third.Headers.GetValues("X-NineLives-Last-Sequence-Id").Single();
        using var fourth = await client.GetAsync($"/api/v1/audit/export/cef?afterSequenceId={last}");
        Assert.Equal((1, 0), (await LinesAsync(third), await LinesAsync(fourth)));
        Assert.Equal(last, fourth.Headers.GetValues("X-NineLives-Last-Sequence-Id").Single());
        Assert.Equal(2, (await store.GetAuditEntriesAsync(5000, 0)).Count(e => e.Action == "audit.export"));

        // The file for auditors holds everything in order, and ends with the entry for its own export
        using var file = await client.GetAsync("/api/v1/audit/export/cef?complete=true");
        var lines = (await file.Content.ReadAsStringAsync()).Split('\n', StringSplitOptions.RemoveEmptyEntries);
        var all = await store.GetAuditEntriesAsync(5000, 0);
        Assert.Equal(all.Count, lines.Length);
        Assert.All(lines.Zip(all), pair => Assert.Contains(pair.Second.EntryHash, pair.First));
        Assert.Equal("audit.export", all[^1].Action);
        Assert.StartsWith("ninelives-audit-", file.Content.Headers.ContentDisposition!.FileName);
    }

    [Fact]
    public async Task Metrics_ReportTheWorkThatIsWaiting()
    {
        var azure = new FakeAzure { Status = HttpStatusCode.ServiceUnavailable };
        await using var factory = new ApiFactory(azure);
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        using var client = AdminClient(factory);
        await store.SaveCaseAsync(NewCase("CASE-1"));
        await store.SaveCaseAsync(NewCase("CASE-2") with { AssignedTo = "ana@corp.local" });
        await store.SaveCaseAsync(NewCase("CASE-3") with { Status = CaseStatus.Closed });

        var metrics = await client.GetStringAsync("/metrics");

        Assert.Contains("ninelives_active_cases 2\n", metrics.ReplaceLineEndings("\n"));
        Assert.Contains("ninelives_unassigned_cases 1\n", metrics.ReplaceLineEndings("\n"));
        Assert.Contains("ninelives_terminating_chambers 0\n", metrics.ReplaceLineEndings("\n"));
        Assert.Contains("ninelives_audit_backlog_available 1", metrics);
        var system = await client.GetFromJsonAsync("/api/v1/system", NineLivesJsonContext.Default.SystemStatusResponse);
        Assert.True(system!.AuditShippingEnabled);
        Assert.NotNull(system.AuditBacklog);
        Assert.True(system.AuditBacklog.Waiting > 0);
        Assert.Equal(system.AuditBacklog.Head, system.AuditBacklog.Waiting);
        Assert.Null(system.AuditBacklog.Acknowledged);
        Assert.Matches(@"ninelives_audit_unshipped_entries [1-9]", metrics);
        Assert.Matches(@"(?m)^ninelives_audit_unshipped_seconds [0-9]+\r?$", metrics);
        Assert.Contains("ninelives_saml_certificate_days_left 89\n", metrics.ReplaceLineEndings("\n"));
    }

    [Fact]
    public async Task LongReasons_AreShortenedBeforeTheyReachTheLedger()
    {
        await using var factory = new ApiFactory(new FakeAzure());
        var store = factory.Services.GetRequiredService<IAuditAndCaseStore>();
        var chamber = await factory.Services.GetRequiredService<INekoChamberOrchestrator>()
            .LaunchChamberAsync("CASE-X", null, null, NekoBrowserProfile.Firefox, 5, TestActor.Named("op"));
        using var client = AdminClient(factory);

        await client.PostAsJsonAsync(
            $"/api/v1/chambers/{chamber.ChamberId}/burn", new BurnChamberRequest(new string('r', 100_000)), NineLivesJsonContext.Default.BurnChamberRequest);

        Assert.Equal(500, (await store.GetChamberAsync(chamber.ChamberId))!.BurnReason!.Length);
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        _directory.Delete(recursive: true);
    }

    // =========================================================================
    // Audit export
    // =========================================================================

    [Fact]
    public async Task AuditExport_LacksEntriesAfterACrash_IsCompletedOnce()
    {
        var export = Path.Combine(_directory.FullName, "audit.jsonl");
        var database = Database("export");
        using (var store = OpenStore(database, export))
        {
            await AppendAsync(store, 3);
        }

        Assert.Equal([1, 2, 3], ExportedSequence(export));
        Assert.Equal((byte)'{', (await File.ReadAllBytesAsync(export))[0]);

        // Killed after the commit of two entries, and in the middle of writing the first of them
        using (var store = OpenStore(database))
        {
            await AppendAsync(store, 2);
        }

        await File.AppendAllTextAsync(export, "{\"sequenceId\":4,\"entryId\":\"aud_");
        using (var store = OpenStore(database, export))
        {
            await store.InitializeAsync();
            Assert.Equal([1, 2, 3, null, 4, 5], ExportedSequence(export));
            await AppendAsync(store, 1);
        }

        using (var store = OpenStore(database, export))
        {
            await store.InitializeAsync();
        }

        Assert.Equal([1, 2, 3, null, 4, 5, 6], ExportedSequence(export));
    }

    [Fact]
    public async Task AuditExport_FileWasRotatedAwayOrDatabaseRestored_GetsOnlyNewEntries()
    {
        var export = Path.Combine(_directory.FullName, "audit.jsonl");
        var database = Database("rotated");
        using (var store = OpenStore(database, export))
        {
            await AppendAsync(store, 3);
            await store.FlushExportAsync();
            File.Move(export, export + ".1");
            await AppendAsync(store, 1);
            await store.FlushExportAsync();
            Assert.Equal([4], ExportedSequence(export));
        }

        File.Delete(export);
        using (var store = OpenStore(database, export))
        {
            await store.InitializeAsync();
            Assert.False(File.Exists(export));
            await AppendAsync(store, 1);
            await store.FlushExportAsync();
            Assert.Equal([5], ExportedSequence(export));
        }

        // The restored database is older than the file and gives its next entry a number that the file already has
        using (var store = OpenStore(Database("restored"), export))
        {
            await AppendAsync(store, 1);
            await store.FlushExportAsync();
            Assert.NotNull(store.MissingEntries);
        }

        Assert.Equal([5, 1], ExportedSequence(export));
    }

    /// <summary>The first look at the file came late, and by then the ledger had more entries than the file.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AuditExport_OfARestoredDatabaseCouldNotBeOpenedAtTheStart_StillGetsEveryNewEntry(bool isReadable)
    {
        if (OperatingSystem.IsWindows())
        {
            return; // Has no such permissions
        }

        var export = Path.Combine(_directory.FullName, "audit.jsonl");
        using (var before = OpenStore(Database("before"), export))
        {
            await AppendAsync(before, 3);
        }

        var mode = File.GetUnixFileMode(export);
        File.SetUnixFileMode(export, isReadable ? UnixFileMode.UserRead : UnixFileMode.None);
        using var store = OpenStore(Database("older"), export);
        await store.InitializeAsync();
        await AppendAsync(store, 4);
        await store.FlushExportAsync();

        File.SetUnixFileMode(export, mode);
        await AppendAsync(store, 1);
        await store.FlushExportAsync();

        Assert.Equal([1, 2, 3, 1, 2, 3, 4, 5], ExportedSequence(export));
        Assert.NotNull(store.MissingEntries);
    }

    /// <summary>
    /// Only so is an entry still there after a power failure when somebody has been told that it was saved. SQLite keeps this
    /// setting for each connection, and most of them rely on what the library was built with.
    /// </summary>
    [Fact]
    public async Task EveryConnection_WaitsForTheDisk()
    {
        using var store = OpenStore(Database("disk"));
        await store.InitializeAsync();
        await using var connection = new SqliteConnection(ConnectionString(Database("disk")));
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        const long full = 2;

        command.CommandText = "PRAGMA journal_mode;";
        Assert.Equal("wal", await command.ExecuteScalarAsync());
        command.CommandText = "PRAGMA synchronous;";
        Assert.Equal(full, await command.ExecuteScalarAsync());
    }

    /// <summary>Whoever computes a new chain has a ledger without a mistake. The last line of the file still has the old hash.</summary>
    [Fact]
    public async Task LedgerThatWasWrittenAnew_IsNoticedAtTheNextStart()
    {
        var export = Path.Combine(_directory.FullName, "audit.jsonl");
        using (var real = OpenStore(Database("real"), export))
        {
            await AppendAsync(real, 3);
        }

        using (var forged = OpenStore(Database("forged")))
        {
            await AppendAsync(forged, 5, "{\"note\":\"nothing happened\"}");
        }

        using (var store = OpenStore(Database("forged"), export))
        {
            await store.InitializeAsync();
            Assert.True((await store.VerifyAuditChainAsync()).IsValid);
            Assert.StartsWith("Entry 3 is another one", store.MissingEntries, StringComparison.Ordinal);
            await AppendAsync(store, 1);
        }

        Assert.Equal([1, 2, 3, 6], ExportedSequence(export));

        // The entry about it is in both by then
        using (var store = OpenStore(Database("forged"), export))
        {
            await store.InitializeAsync();
            Assert.Null(store.MissingEntries);
        }
    }

    [Fact]
    public async Task AuditExport_OfManyWhoDoNotWaitForTheStart_IsStillInOrder()
    {
        for (var round = 0; round < 20; round++)
        {
            var export = Path.Combine(_directory.FullName, $"many-{round}.jsonl");
            using (var store = OpenStore(Database($"many-{round}"), export))
            {
                await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() => AppendAsync(store, 2))));
            }

            Assert.Equal(Enumerable.Range(1, 16).Select(i => (long?)i), ExportedSequence(export));
        }
    }

    [Fact]
    public async Task AuditExport_OfAStoreThatWasNotInitialised_ReportsNothingMissing()
    {
        var export = Path.Combine(_directory.FullName, "audit.jsonl");
        var database = Database("continued");
        using (var store = OpenStore(database, export))
        {
            await AppendAsync(store, 3);
        }

        using (var store = OpenStore(database, export))
        {
            await AppendAsync(store, 2);
            await store.FlushExportAsync();
            Assert.Null(store.MissingEntries);
        }

        Assert.Equal([1, 2, 3, 4, 5], ExportedSequence(export));
    }

    /// <summary>A virus scanner that looks at the file each time it is opened held up every change of a case, once for 13 seconds.</summary>
    [Fact]
    public async Task AuditExport_CannotBeOpenedForAWhile_HoldsUpNobody()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // Has no file that lets whoever opens it wait
        }

        var export = Path.Combine(_directory.FullName, "slow.jsonl");
        using (var make = System.Diagnostics.Process.Start("mkfifo", export))
        {
            await make.WaitForExitAsync();
        }

        using var store = OpenStore(Database("slow"), export);
        await AppendAsync(store, 20).WaitAsync(TimeSpan.FromSeconds(20));
        Assert.True((await store.VerifyAuditChainAsync()).IsValid);

        // The writer goes on as soon as somebody reads
        await using var file = new FileStream(export, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        await store.FlushExportAsync();
        using var reader = new StreamReader(file);
        for (var i = 1; i <= 20; i++)
        {
            var line = await reader.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(20));
            Assert.Equal(i, JsonDocument.Parse(line!).RootElement.GetProperty("sequenceId").GetInt64());
        }
    }

    [Fact]
    public async Task AuditExport_CannotBeWrittenForAWhile_CatchesUpWithoutRestart()
    {
        var export = Path.Combine(_directory.FullName, "audit.jsonl");
        using var store = OpenStore(Database("blocked"), export);
        await AppendAsync(store, 2);
        await store.FlushExportAsync();

        File.Move(export, export + ".kept");
        Directory.CreateDirectory(export);
        await AppendAsync(store, 2);
        await store.FlushExportAsync();

        Directory.Delete(export);
        File.Move(export + ".kept", export);
        await AppendAsync(store, 1);
        await store.FlushExportAsync();

        Assert.Equal([1, 2, 3, 4, 5], ExportedSequence(export));
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    /// <summary>The sequence number of each line, or null for a line that is not an entry.</summary>
    private static List<long?> ExportedSequence(string path) => File.ReadAllLines(path).Select(line =>
    {
        try
        {
            return JsonDocument.Parse(line).RootElement.GetProperty("sequenceId").GetInt64();
        }
        catch (JsonException)
        {
            return (long?)null;
        }
    }).ToList();

    private string Database(string name) => Path.Combine(_directory.FullName, $"{name}.db");

    private static SqliteAuditAndCaseStore OpenStore(string path, string exportPath = "") => new(
        Options.Create(new StorageOptions { SqliteConnectionString = ConnectionString(path), AuditLogExportPath = exportPath }),
        new AuditHashChain(),
        NullLogger<SqliteAuditAndCaseStore>.Instance);

    private static string ConnectionString(string pathOrName) => pathOrName.StartsWith("memory-", StringComparison.Ordinal)
        ? $"Data Source={pathOrName};Mode=Memory;Cache=Shared"
        : $"Data Source={pathOrName};Pooling=False";

    /// <summary>A database that a second connection can tamper with, without writing to disk for every entry.</summary>
    private sealed class SharedMemoryDatabase : IDisposable
    {
        private readonly SqliteConnection _keepAlive;

        public SharedMemoryDatabase()
        {
            _keepAlive = new SqliteConnection(ConnectionString(Name));
            _keepAlive.Open();
        }

        public string Name { get; } = $"memory-{Guid.NewGuid():N}";

        public void Dispose() => _keepAlive.Dispose();
    }

    private static (bool, long) Summarise(AuditVerificationResult result) => (result.IsValid, result.TotalEntries);

    private static async Task AppendAsync(IAuditAndCaseStore store, int count, string details = "{}")
    {
        for (var i = 0; i < count; i++)
        {
            await store.AppendAuditAsync("actor", "role", "method", "203.0.113.7", "test.entry", "Test", $"{i}", "Success", details);
        }
    }

    /// <summary>The background service may be shipping too, so wait until nothing is left for either.</summary>
    private static async Task WaitForIdleAsync(IAuditShipper shipper)
    {
        AuditShippingResult result;
        do
        {
            result = await shipper.ShipPendingAsync();
            Assert.True(result.Succeeded);
        }
        while (result.Shipped > 0);
    }

    private static void Execute(string path, string sql)
    {
        using var connection = new SqliteConnection(ConnectionString(path));
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    /// <summary>The commands find the database the way the container does, through the environment.</summary>
    private static IDisposable UseLiveDatabase(string path, string? exportPath = null)
    {
        const string variable = "Storage__SqliteConnectionString", export = "Storage__AuditLogExportPath";
        Environment.SetEnvironmentVariable(variable, $"Data Source={path};Cache=Shared");
        Environment.SetEnvironmentVariable(export, exportPath ?? $"{path}.jsonl");
        return new Restore(() =>
        {
            Environment.SetEnvironmentVariable(variable, null);
            Environment.SetEnvironmentVariable(export, null);
        });
    }

    private sealed class Restore(Action action) : IDisposable
    {
        public void Dispose() => action();
    }

    [Fact]
    public async Task UnconfirmedWorkspaceSurvivesRetentionAndTheRecentListLimitUntilReconciled()
    {
        using var store = OpenStore(Database("pending"));
        var now = DateTimeOffset.UtcNow;
        var old = now.AddDays(-60);
        var closed = NewCase("CASE-HOLD") with { Status = CaseStatus.Closed, CreatedAtUtc = old, UpdatedAtUtc = old };
        await store.SaveCaseAsync(closed);
        var missing = new DetonationChamber("chm-lost", closed.CaseId, "", "", NekoBrowserProfile.Firefox, "https://example.test/", null,
            0, 0, "", "", "", ChamberStatus.Failed, "ana@corp.local", old, old.AddMinutes(15), old, "Check NINELIVES_CHAMBER_ID=chm-lost");
        await store.SaveChamberAsync(missing);
        await store.SaveChamberAsync(missing with
        {
            ChamberId = "chm-adhoc",
            CaseId = DetonationChamber.WithoutCase,
            BurnReason = "Check NINELIVES_CHAMBER_ID=chm-adhoc",
            BurnedAtUtc = old.AddMinutes(10)
        });
        await store.SaveChamberAsync(missing with
        {
            ChamberId = "chm-new",
            Status = ChamberStatus.Burned,
            BurnReason = "Finished",
            CreatedAtUtc = now
        });
        Assert.Equal("chm-new", Assert.Single(await store.ListChambersAsync(limit: 1)).ChamberId);
        var actor = new AuditActor("admin@corp.local", "PlatformAdmin", "SAML2", "203.0.113.7");
        await Assert.ThrowsAsync<InvalidOperationException>(() => store.DeleteCaseAsync(closed.CaseId, "test", actor));
        Assert.Equal(0, await store.DeleteClosedCasesAsync(now.AddDays(-30), 10));
        Assert.Equal(["chm-lost", "chm-adhoc"], (await store.UnconfirmedChambersAsync(default)).Items.Select(x => x.ChamberId));
        Assert.True(await store.ConfirmChamberEndAsync("chm-lost", "INC-42", actor));
        await store.AppendAuditAsync(new LedgerEntry(AuditActor.System("chamber-reaper"), "chamber.burn",
            "DetonationChamber", "chm-adhoc", "Success", new()));
        Assert.Empty((await store.UnconfirmedChambersAsync(default)).Items);
        Assert.True(await store.DeleteCaseAsync(closed.CaseId, "done", actor));
        Assert.Equal(1, await store.DeleteClosedCasesAsync(now.AddDays(-30), 10));
    }

    private static InvestigationCase NewCase(string id) => new(
        id, "t", "Manual", null, null, null, null, null, "High", CaseStatus.Open, "seed", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow,
        10, ThreatVerdict.Benign, "raw", [], [], [], null, []);

    private static HttpClient AdminClient(ApiFactory factory)
    {
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Api-Key", ApiFactory.ApiKey);
        return client;
    }

    private sealed class FakeAzure : HttpMessageHandler, IHttpClientFactory
    {
        public HttpStatusCode Status { get; set; } = HttpStatusCode.NoContent;
        public List<JsonElement> Records { get; } = [];
        public int LargestRequest { get; private set; }

        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.RequestUri!.Host == "login.microsoftonline.com")
            {
                return new(HttpStatusCode.OK) { Content = new StringContent("""{"access_token":"t","expires_in":3599}""", Encoding.UTF8, "application/json") };
            }

            Assert.Equal(new AuthenticationHeaderValue("Bearer", "t"), request.Headers.Authorization);
            var body = await request.Content!.ReadAsByteArrayAsync(ct);
            if (Status == HttpStatusCode.NoContent)
            {
                LargestRequest = Math.Max(LargestRequest, body.Length);
                Records.AddRange(JsonDocument.Parse(body).RootElement.EnumerateArray());
            }

            return new(Status) { Content = new StringContent(string.Empty) };
        }
    }

    private sealed class FullDisk : ISessionRevocationStore
    {
        private static SqliteException Full() => new("database or disk is full", 13);

        public Task<bool> RevokeSessionAsync(string sessionId, DateTimeOffset expiresAtUtc, CancellationToken ct = default) => throw Full();
        public bool IsSessionRevoked(string sessionId) => false;
        public DateTimeOffset Deadline(AuthenticatedPrincipal principal) => principal.ExpiresAtUtc;
        public Task<bool> RecordActivityAsync(AuthenticatedPrincipal principal, CancellationToken ct) => throw Full();
        public Task RememberSessionAsync(AuthenticatedPrincipal principal, string sourceIp, CancellationToken ct = default) => throw Full();
        public Task<IReadOnlyList<SignedInSession>> GetSessionsAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<SignedInSession>>([]);
        public Task RememberIdpSessionAsync(string sessionIndex, string sessionId, DateTimeOffset expiresAtUtc, CancellationToken ct = default) => throw Full();
        public Task<IReadOnlyList<(string SessionId, DateTimeOffset ExpiresAtUtc)>> FindIdpSessionsAsync(string sessionIndex, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<(string SessionId, DateTimeOffset ExpiresAtUtc)>>([]);
        public Task RecordSessionsEndedAsync(string person, DateTimeOffset endedAtUtc, CancellationToken ct = default, bool endOwned = false) => throw Full();
        public DateTimeOffset? GetSessionsEndedBefore(string person) => null;
    }

    private sealed class ApiFactory(FakeAzure azure, string? database = null) : WebApplicationFactory<Program>
    {
        public const string ApiKey = "nl_operations_admin_key_0123456789";

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Storage:SqliteConnectionString"] = database is null ? "Data Source=:memory:" : ConnectionString(database),
                ["Storage:AuditLogExportPath"] = string.Empty,
                ["Kasm:DryRunMode"] = "true",
                ["Cyberbro:Enabled"] = "false",
                ["Security:ApiKeys:0:Name"] = "ops",
                ["Security:ApiKeys:0:Secret"] = ApiKey,
                ["Security:ApiKeys:0:Roles:0"] = NineLivesRoles.PlatformAdmin,
                ["Sentinel:Enabled"] = "true",
                ["Sentinel:TenantId"] = "tenant",
                ["Sentinel:ClientId"] = "client",
                ["Sentinel:ClientSecret"] = "secret",
                ["Sentinel:DceEndpoint"] = "https://dce.example.net",
                ["Sentinel:DcrImmutableId"] = "dcr-1",
                ["Saml2:IdpSigningCertificatesPem:0"] = CertificateFor(days: 90)
            }));
            builder.ConfigureServices(services => services.AddSingleton<IHttpClientFactory>(azure));
        }

        private static string CertificateFor(int days)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var certificate = new CertificateRequest("CN=idp", key, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(days));
            return certificate.ExportCertificatePem();
        }
    }
}
