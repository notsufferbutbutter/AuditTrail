-- 005: analysis_state was planned for a scheduled analysis worker. Rules run directly on
-- ingest instead, so the table was never used. Remove it to keep the schema minimal.
DROP TABLE IF EXISTS analysis_state;
