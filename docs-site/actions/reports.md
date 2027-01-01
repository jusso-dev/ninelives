# Reports

**Reports** says what became of the cases of a period: for a meeting, for a manager, or to find out which rule costs your team the most time. Everybody who can read cases can open it, at `/#reportsCard`.

## Choose a period

Choose the last 7, 30 or 90 days, this month, last month, or **Other period** with your own dates, up to a year (365 days, or 366 for a leap year — for a full calendar year on 2 January, pick **Other period** with `YYYY-01-01` to `YYYY-12-31`). Days are in **UTC** across the report heading, chart, CSV export, and case timestamps (so analysts and managers in different time zones or across daylight saving see identical figures), and the last day counts. The address keeps the period, so you can send a link: `/#reportsCard?period=last-month`.

The default is **Last 30 days**. Select **Refresh** to update the same period. Figures stay readable while **Updating report…** appears. Check **Counted at** before sharing them. If you change dates, the old figures, **Print** and **Download CSV** disappear until the selected period loads. If either date is blank, fill in both. For a load error, check the dates and select **Try Again** if offered.

![Reports with the end date cleared and the previous export hidden](/screenshots/26-report-dates.png)

**Print** leaves out the menu and the buttons. In the print window of a browser, you can also save the page as a PDF. **Download CSV** includes the cases still held for the period, up to 50,000, with their recorded times (using inclusive `createdFrom` and exclusive `createdBefore`, matching **Reports**; note that filtering the **Cases** queue with **Status = Closed** uses **closed** dates instead, so cases opened on 31 December and closed on 1 January appear in December's **Reports** and its CSV, while a queue filter of `Closed` in December shows only cases closed in December). If you pull monthly or annual figures from your own script, use `createdFrom=<first-day>&createdBefore=<next-period-first-day>` rather than `createdAfter` (which is strictly exclusive for polling cursors and omits cases at exact `00:00:00Z`); see [Reading the queue with a script](/reference/api#reading-the-queue-with-a-script).

## What is counted

All figures are about the cases that **came in** during the period, as they are **now**. A case from the last day of the month that was closed a week later counts as closed. When somebody corrects a decision, the report has the new one.

| Figure | Meaning |
| :--- | :--- |
| **Received** | All cases, whatever they came from. **Previously** is the number in the period of the same length before it. |
| **Confirmed threats** | Closed as a true positive. |
| **No threat** | Closed as a benign or a false positive. |
| **Median to first look** | The time until a person first assigned a case, changed it or wrote a note. Half of the cases were faster, and one that lay around over the holidays does not change it much. A playbook does not count, and neither does being assigned from the queue. |
| **Median to closing** | The time until the first closing. Nights and weekends count. |

Select a chart bar to see its cases in the queue. You can also select the count under **Received** or **Still open** when it is greater than zero. A zero count is plain text.

## Hand over a shift

Anyone with `cases:read` can check these figures. Use a human console role such as `SocViewer`. Assigning a case or changing its answer mark still requires `cases:update` and the usual case permissions.

1. Choose **Last month** or **Other period**. Check the UTC dates and the time the figures were counted. The default is **Last 30 days**. Everything here follows the date the case arrived.
2. Read the number timed under each median. **1 of 2 timed** means one case has the timestamp for that measure. A dash means there is no median. A reopened case keeps its first closing time. **Active without a recorded first look** counts open or in-progress cases without a recorded first action. Reading alone leaves no such timestamp.
3. Select **Active and unassigned** to see individual active cases without an owner. An assigned case can still lack a first look in older data. These counts can overlap. Avoid adding them together.
4. Select **Closed reports awaiting a reply** to open **Reply needed by date received**. Check **Created (UTC)** in the queue. A report that arrived in March and closed in April belongs to March here. The original **Reply needed to reporter** view shows **Closed (UTC)**. This includes unverified reporters for manual review. Verify the address independently before replying. The count indicates a missing answer mark. It cannot establish delivery.
5. Both links turn off campaign grouping and keep the dates. A zero is plain text. The queue is live. For more than 200 cases use the filtered queue CSV, up to 50,000. Narrow the dates if needed. **Download CSV** on Reports still covers the whole period.
6. After assigning a case or marking a reply, return to **Reports** and select **Refresh**. Use **Undo Answered** if the mark was accidental, then refresh again. Clear the dates or return to **Active cases** and reset the assignee and grouping to leave the filtered view.

![Two reports received, one timed, one unassigned and one closed report awaiting a reply](/screenshots/32-shift-report.png)

![A closed report filtered by date received with its creation time in the final column](/screenshots/33-replies-received.png)

If the numbers change during handover, check for an intervening assignment, answer or reopened case. If a refresh fails, check the warning and last count time. A changed or invalid date hides the old figures. After upgrading, reload the console. Older servers omit these counters. No new setting, background job, outbound message or data migration is involved. Rolling back removes the new view. Choose an existing filter again if a saved link names the new one.

## What to do with the tables

- **Automated verdict and decision** compares what NineLives said with what your team decided. Look at threats that had the verdict `Benign` or `Unknown` first, because nobody would have been warned about them. Below the table, NineLives also notes how many cases from the period were reopened and how many had their first closing decision changed. To audit **which** cases had a wrong automated verdict or a changed decision — and **who closed or corrected them** — click **Download CSV** (which lists `Verdict when closed`, `First closed by`, `First classification`, `Closed by`, `Classification`, and `Times reopened` for first and current closures in the exact same UTC period), and check the **Audit ledger** for intermediate corrections on reopened cases.
- **Rules with the most false alarms** lists the [rules](/actions/artifact-analysis) that matched in at least one false positive. A benign positive is not a mistake of a rule: what it found was there.
- **Emails that several people reported** shows the campaigns. A report whose sender is unverified does not count, because anybody can send one with any name and subject.
- **Where the cases came from** separates Microsoft Sentinel, uploaded files and what was entered by hand.

When more than ten groups qualify, the heading shows **Top 10** and the number omitted. This also appears on paper. The number counts groups, not cases. For example, **Top 10 (1 omitted)** under email subjects means eleven subjects qualified. The false alarm table counts only rules with a false positive. The figures above the tables use the entire retained period.

![Ten reported subjects and one further subject omitted from the ranking](/screenshots/27-report-coverage.png)

With `cases:read`, choose **Reports**, check **Counted at** and the dates, then choose **Print** or **Download CSV**. If the selected period or its equal-length predecessor exceeds 50,000 cases, the error identifies the affected period. Shorten the selection until both fit. For a complete case list, download adjacent date ranges and reconcile case IDs. Medians, distinct reporters and rankings cannot be added across exports. Use the CSV rows to recompute them where the data permits.

## Prepare a quarterly board page

1. Anyone with `cases:read`, including a SocViewer, can choose **Other period**. Enter the actual quarter in UTC, for example 1 October through 31 December. **Last 90 days** omits two days of this quarter.
2. Record **Counted at** and the **Received** count. If **Received** is zero, check the dates and any notice about deleted cases, then skip to step 5. Otherwise, select the **Received** count to open the queue. **Load More** displays up to 200 rows. For a larger quarter, use **Download CSV** in Reports for the complete count. Narrow the dates or other queue filters to inspect individual cases. Grouping in the active queue keeps every report as a separate case. The email table groups verified reports by subject, so compare evidence before treating a shared subject as one campaign.
3. Compare **Download CSV** with the current decisions. A reopened case can be open today and still have an earlier closing time. Count rows with **Times reopened** above zero once each. Compare **First classification** with the current nonempty **Classification** to count changed decisions. Check the ledger for intermediate changes.
4. For each median, omit missing times and measure from creation to **First look** or **First closed**. Short medians display in seconds, with `<1 sec` for a time below one second. CSV timestamps show whole seconds, so use the numeric hours columns for greater precision. Multiply by 3,600 to convert to seconds.
5. Select **Print** and preview A4 portrait at 100% with browser headers and footers off. The compact layout is automatic. Longer tables can continue onto further pages. Check all pages for sensitive subjects before sharing. If counts change during review, refresh and take a fresh CSV at the same time.

![Quarterly totals for 60 fictional reports, with 19 seconds to first look and closing](/screenshots/24-quarterly-report.png)

[See the one-page A4 example with all four tables](/screenshots/25-quarterly-print.png)

## Review the first week

On Friday choose **Other period** from Monday through Friday in UTC. Save the CSV and record the time. Check the reporting mailbox against the cases, including failures in the playbook. **Email or file** includes manual uploads too, so the source total alone cannot prove that every message arrived.

Record how many reports still need a decision, the two median times and how many confirmed threats started as Benign or Unknown. In **Cases**, choose **Reply needed to reporter** and check the dates for outstanding final replies. Compare the same measures and working hours with a previous week if you have a baseline. A faster first look does not establish that a threat was contained. Without a baseline, keep this week for the next comparison.

## When analysts disagree

1. Choose the UTC dates when the disputed reports arrived. If the team reviewed last week's reports today, include last week. Look in **Emails that several people reported** for rows with both **True positive** and **No threat**. This is a reason to compare evidence. The same subject can occur in different messages and a destination can change.
2. In **Cases**, select **All statuses**, search the subject and check the sender, attachments, links, time of inspection and **Seen before**. Compare the findings in **Activity**. Use the CSV and ledger for attribution. Only compare like evidence.
3. Have a second analyst check the disputed cases. A person with `cases:update` can reopen a mistaken decision, record the evidence and close it again. Correct each affected case separately. Check **Reply needed to reporter** and send corrections in the mail client. Changing a case does not recall mail or undo a block.
4. Agree on a short decision rule for the next shift, including which evidence requires escalation. Record the reason in the finding. Repeat the comparison next week and check earlier decisions in the ledger. Reports reflects current decisions, so save the original CSV before making corrections.

## What is not in it

The report does not compare the people who work on the cases, and it does not name those who reported an email.

If old cases are deleted (`Storage__DeleteClosedCasesAfterDays`), a report about the time before that has only the ones that are left, and says so. The comparison with the period before is left out then.
