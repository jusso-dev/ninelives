# Reports

**Reports** says what became of the cases of a period: for a meeting, for a manager, or to find out which rule costs your team the most time. Everybody who can read cases can open it, at `/#reportsCard`.

## Choose a period

Choose the last 7, 30 or 90 days, this month, last month, or **Other period** with your own dates, up to a year (365 days, or 366 for a leap year — for a full calendar year on 2 January, pick **Other period** with `YYYY-01-01` to `YYYY-12-31`). Days are in **UTC** across the report heading, chart, CSV export, and case timestamps (so analysts and managers in different time zones or across daylight saving see identical figures), and the last day counts. The address keeps the period, so you can send a link: `/#reportsCard?period=last-month`.

**Print** leaves out the menu and the buttons. In the print window of a browser, you can also save the page as a PDF. **Download CSV** has every case of the period with all its times (using inclusive `createdFrom` and exclusive `createdBefore`, matching **Reports**; note that filtering the **Cases** queue with **Status = Closed** uses **closed** dates instead, so cases opened on 31 December and closed on 1 January appear in December's **Reports** and its CSV, while a queue filter of `Closed` in December shows only cases closed in December). If you pull monthly or annual figures from your own script, use `createdFrom=<first-day>&createdBefore=<next-period-first-day>` rather than `createdAfter` (which is strictly exclusive for polling cursors and omits cases at exact `00:00:00Z`); see [Reading the queue with a script](/reference/api#reading-the-queue-with-a-script).

## What is counted

All figures are about the cases that **came in** during the period, as they are **now**. A case from the last day of the month that was closed a week later counts as closed. When somebody corrects a decision, the report has the new one.

| Figure | Meaning |
| :--- | :--- |
| **Received** | All cases, whatever they came from. **Previously** is the number in the period of the same length before it. |
| **Confirmed threats** | Closed as a true positive. |
| **No threat** | Closed as a benign or a false positive. |
| **Median to first look** | The time until a person first assigned a case, changed it or wrote a note. Half of the cases were faster, and one that lay around over the holidays does not change it much. A playbook does not count, and neither does being assigned from the queue. |
| **Median to closing** | The time until the first closing. Nights and weekends count. |

A click on a bar, on **Received** or on **Still open** shows those cases in the queue.

## What to do with the tables

- **Automated verdict and decision** compares what NineLives said with what your team decided. Look at threats that had the verdict `Benign` or `Unknown` first, because nobody would have been warned about them. Below the table, NineLives also notes how many cases from the period were reopened and how many had their first closing decision changed. To audit **which** cases had a wrong automated verdict or a changed decision — and **who closed or corrected them** — click **Download CSV** (which lists `Verdict when closed`, `First closed by`, `First classification`, `Closed by`, `Classification`, and `Times reopened` for first and current closures in the exact same UTC period), and check the **Audit ledger** for intermediate corrections on reopened cases.
- **Rules with the most false alarms** lists the [rules](/actions/artifact-analysis) that matched in at least one false positive. A benign positive is not a mistake of a rule: what it found was there.
- **Emails that several people reported** shows the campaigns. A report whose sender is unverified does not count, because anybody can send one with any name and subject.
- **Where the cases came from** separates Microsoft Sentinel, uploaded files and what was entered by hand.

## What is not in it

The report does not compare the people who work on the cases, and it does not name those who reported an email.

If old cases are deleted (`Storage__DeleteClosedCasesAfterDays`), a report about the time before that has only the ones that are left, and says so. The comparison with the period before is left out then.
