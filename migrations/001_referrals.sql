-- Rode UMA vez no banco risoplay-db (as 2 primeiras linhas falham se a coluna já existir).
ALTER TABLE players ADD COLUMN ref_code TEXT;
ALTER TABLE players ADD COLUMN referred_by TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_players_refcode ON players(ref_code);
CREATE TABLE IF NOT EXISTS referrals (id INTEGER PRIMARY KEY AUTOINCREMENT, referrer_id TEXT NOT NULL, referred_id TEXT NOT NULL UNIQUE, status TEXT NOT NULL DEFAULT 'pending', bonus_friend INTEGER NOT NULL DEFAULT 0, reward_referrer INTEGER, created_at INTEGER NOT NULL, rewarded_at INTEGER);
CREATE INDEX IF NOT EXISTS idx_ref_referrer ON referrals(referrer_id, status);
INSERT OR IGNORE INTO config(key,value) VALUES ('ref_reward_inviter','80'),('ref_bonus_friend','10'),('ref_goal','50'),('ref_max_invites','30'),('ref_window_days','3'),('ref_block_same_ip','1');
