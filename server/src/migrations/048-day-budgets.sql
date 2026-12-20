-- Daily allowances survive a restart (lib/day-budget.js).
--
-- The mail, event and platform-speech allowances were counted in process memory
-- only, so every deploy forgave the day so far and a second app container would
-- have doubled every organization's allowance. They are still counted in memory
-- (the check stays off the database), and written behind here every minute and
-- on SIGTERM, as a delta, and read back at boot.
CREATE TABLE IF NOT EXISTS day_budgets (
  budget        TEXT NOT NULL,
  key           TEXT NOT NULL,
  day           BIGINT NOT NULL,
  n             BIGINT NOT NULL DEFAULT 0,
  told          BOOLEAN NOT NULL DEFAULT FALSE,
  PRIMARY KEY (budget, key, day)
);
