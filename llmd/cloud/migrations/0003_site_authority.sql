-- S9: metadata only; existing canonical snapshot table is reused.
CREATE TABLE IF NOT EXISTS llmd_site_authority (
 agent_id TEXT PRIMARY KEY,
 actor TEXT NOT NULL,
 owner_id TEXT NOT NULL,
 epoch TEXT NOT NULL UNIQUE,
 operator_generation TEXT NOT NULL,
 device_generation TEXT NOT NULL,
 bound_operator_generation TEXT NOT NULL,
 bound_device_generation TEXT NOT NULL,
 device_hash TEXT NOT NULL CHECK(length(device_hash)=64),
 operator_enabled INTEGER NOT NULL CHECK(operator_enabled IN (0,1)),
 device_enabled INTEGER NOT NULL CHECK(device_enabled IN (0,1))
);
