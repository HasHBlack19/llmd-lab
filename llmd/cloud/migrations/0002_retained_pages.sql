-- Offline emulator only; activate explicitly after platform review.
CREATE TABLE IF NOT EXISTS llmd_v2_retained_pages (
  agent_id TEXT NOT NULL REFERENCES llmd_v2_device_state(agent_id),
  page TEXT NOT NULL,
  body TEXT NOT NULL,
  PRIMARY KEY(agent_id,page)
);
