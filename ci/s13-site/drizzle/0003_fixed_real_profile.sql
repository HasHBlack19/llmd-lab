ALTER TABLE llmd_site_authority ADD COLUMN profile TEXT NOT NULL DEFAULT 'synthetic' CHECK(profile IN ('synthetic','fixed-real-v1'));
--> statement-breakpoint
ALTER TABLE llmd_v2_device_state ADD COLUMN profile TEXT NOT NULL DEFAULT 'synthetic' CHECK(profile IN ('synthetic','fixed-real-v1'));
--> statement-breakpoint
CREATE TRIGGER llmd_snapshot_profile_insert BEFORE INSERT ON llmd_v2_device_state
WHEN EXISTS(SELECT 1 FROM llmd_site_authority WHERE agent_id=NEW.agent_id AND profile<>NEW.profile)
BEGIN SELECT RAISE(ABORT,'profile mismatch'); END;
--> statement-breakpoint
CREATE TRIGGER llmd_snapshot_profile_update BEFORE UPDATE ON llmd_v2_device_state
WHEN OLD.profile<>NEW.profile OR EXISTS(SELECT 1 FROM llmd_site_authority WHERE agent_id=NEW.agent_id AND profile<>NEW.profile)
BEGIN SELECT RAISE(ABORT,'profile mismatch'); END;
--> statement-breakpoint
CREATE TRIGGER llmd_authority_profile_immutable BEFORE UPDATE OF profile ON llmd_site_authority
WHEN OLD.profile<>NEW.profile
BEGIN SELECT RAISE(ABORT,'profile immutable'); END;
