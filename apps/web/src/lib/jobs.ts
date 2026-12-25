/** A job is warned about once this many runs in a row failed. */
export const FAILING = 3;

const NAMES: Record<string, string> = {
  "alert-rules": "Checking Alert Rules",
  "alert-push": "Sending Push Messages",
  "alert-email": "Sending Alert Emails",
  "history-roll-up": "Summarizing History",
  "history-expiry": "Deleting Old History",
  "log-deletions": "Deleting Lines No Longer Shared",
  "log-retention": "Deleting Old Log Lines",
  "log-size-cap": "Keeping Logs Under The Size Cap",
  "command-expiry": "Ending Overdue Changes",
  "session-cleanup": "Removing Ended Sessions",
  "token-cleanup": "Removing Expired Enrollment Tokens",
};

export const jobName = (job: string) => NAMES[job] ?? job;
