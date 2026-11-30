CREATE TABLE `s7_probe` (
  `id` text PRIMARY KEY NOT NULL,
  `rev` integer NOT NULL,
  `generation` integer NOT NULL,
  `active` integer NOT NULL,
  `value` integer NOT NULL
);
