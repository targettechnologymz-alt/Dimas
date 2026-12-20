-- RewardFF — esquema D1 (já aplicado em risoplay-db)
CREATE TABLE IF NOT EXISTS players (id TEXT PRIMARY KEY, device_hash TEXT NOT NULL UNIQUE, install_id TEXT, first_ip TEXT, last_ip TEXT, country TEXT, user_agent TEXT, app_version TEXT, balance INTEGER NOT NULL DEFAULT 0, total_earned INTEGER NOT NULL DEFAULT 0, banned INTEGER NOT NULL DEFAULT 0, ban_reason TEXT, flags INTEGER NOT NULL DEFAULT 0, ref_code TEXT, referred_by TEXT, created_at INTEGER NOT NULL, last_seen INTEGER NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS idx_players_refcode ON players(ref_code);
CREATE INDEX IF NOT EXISTS idx_players_ip ON players(last_ip);
CREATE TABLE IF NOT EXISTS ad_rewards (id INTEGER PRIMARY KEY AUTOINCREMENT, player_id TEXT NOT NULL, kind TEXT NOT NULL, amount INTEGER NOT NULL, ssv_transaction_id TEXT UNIQUE, ad_unit TEXT, ip TEXT, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_rewards_player_day ON ad_rewards(player_id, created_at);
CREATE TABLE IF NOT EXISTS pending_ads (nonce TEXT PRIMARY KEY, player_id TEXT NOT NULL, kind TEXT NOT NULL, ip TEXT, created_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0, tx TEXT);
CREATE INDEX IF NOT EXISTS idx_pending_player ON pending_ads(player_id, created_at);
CREATE TABLE IF NOT EXISTS roulette_spins (id INTEGER PRIMARY KEY AUTOINCREMENT, player_id TEXT NOT NULL, day TEXT NOT NULL, prize INTEGER NOT NULL, ip TEXT, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_spins_player_day ON roulette_spins(player_id, day);
CREATE TABLE IF NOT EXISTS withdrawals (id INTEGER PRIMARY KEY AUTOINCREMENT, player_id TEXT NOT NULL, game_id TEXT NOT NULL, amount INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending', video_seen INTEGER NOT NULL DEFAULT 0, ip TEXT, note TEXT, created_at INTEGER NOT NULL, processed_at INTEGER);
CREATE INDEX IF NOT EXISTS idx_wd_status ON withdrawals(status, created_at);
CREATE TABLE IF NOT EXISTS ip_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL, player_id TEXT, action TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_iplog_ip ON ip_log(ip, created_at);
CREATE TABLE IF NOT EXISTS reviews (id INTEGER PRIMARY KEY AUTOINCREMENT, player_id TEXT, display_name TEXT NOT NULL, avatar_url TEXT, stars INTEGER NOT NULL DEFAULT 5, body TEXT NOT NULL, approved INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT OR IGNORE INTO config(key,value) VALUES ('min_withdraw','500'),('daily_spins','3'),('reward_card_1','5'),('reward_card_2','10'),('card_daily_each','3'),('max_per_ip','8'),('ip_daily_cap','90'),('roulette_weights','{"0":5500,"1":2500,"5":1200,"10":794,"400":6}'),('roulette_400_min_age_days','7'),('roulette_400_daily_cap','1'),('thanks_video_url',''),('server_online','1'),('ref_reward_inviter','80'),('ref_bonus_friend','10'),('ref_goal','50'),('ref_max_invites','30'),('ref_window_days','3'),('ref_block_same_ip','1');

-- Convites (indique um amigo). Para um banco já existente, rode migrations/001_referrals.sql
CREATE TABLE IF NOT EXISTS referrals (id INTEGER PRIMARY KEY AUTOINCREMENT, referrer_id TEXT NOT NULL, referred_id TEXT NOT NULL UNIQUE, status TEXT NOT NULL DEFAULT 'pending', bonus_friend INTEGER NOT NULL DEFAULT 0, reward_referrer INTEGER, created_at INTEGER NOT NULL, rewarded_at INTEGER);
CREATE INDEX IF NOT EXISTS idx_ref_referrer ON referrals(referrer_id, status);
