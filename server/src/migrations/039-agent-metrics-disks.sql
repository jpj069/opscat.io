-- Per-disk usage from the agent (>= 0.5.0): a JSON list of every local disk,
-- [{mount,device,fstype,readonly,used,total,inodesUsed,inodesTotal}], sizes in
-- bytes. NULL for rows from older agents. The ingest compares each sample with
-- the previous one (missing / turned read-only) and one an hour old (filling).
-- disk_used/disk_total keep their meaning (the root filesystem).
ALTER TABLE agent_metrics ADD COLUMN IF NOT EXISTS disks TEXT;
