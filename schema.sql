-- SaarthiSeva database schema (MySQL 8.0+ / MariaDB 10.5+)
-- Run with:  flask --app app init-db     (or: mysql -u root -p < schema.sql)

CREATE DATABASE IF NOT EXISTS saarthiseva CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE saarthiseva;

CREATE TABLE IF NOT EXISTS users (
  id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  role            ENUM('graduate','trainer','official','admin') NOT NULL DEFAULT 'graduate',
  full_name       VARCHAR(120) NOT NULL,
  email           VARCHAR(190) NOT NULL,
  phone           CHAR(10) NULL,
  password_hash   VARCHAR(255) NOT NULL,
  totp_secret     VARCHAR(64) NULL,            -- staff accounts only (2-factor login)
  totp_last_step  BIGINT NOT NULL DEFAULT 0,   -- blocks re-use of a one-time code
  email_verified  TINYINT(1) NOT NULL DEFAULT 0,
  phone_verified  TINYINT(1) NOT NULL DEFAULT 0,
  status          ENUM('pending_otp','under_review','rejected','verified','suspended','removed')
                  NOT NULL DEFAULT 'pending_otp',
  failed_logins   TINYINT UNSIGNED NOT NULL DEFAULT 0,
  locked_until    DATETIME NULL,
  last_login      DATETIME NULL,
  created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_email (email),
  UNIQUE KEY uq_phone (phone),
  KEY idx_role_status (role, status)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS profiles (
  user_id         INT UNSIGNED PRIMARY KEY,
  dob             DATE NOT NULL,
  state           VARCHAR(60) NOT NULL,
  district        VARCHAR(60) NOT NULL,
  pincode         CHAR(6) NOT NULL,
  languages       VARCHAR(200) NOT NULL,
  tracks          VARCHAR(40) NOT NULL,          -- comma separated: election,survey
  degree_type     VARCHAR(40) NOT NULL,
  degree_subject  VARCHAR(80) NOT NULL,
  university      VARCHAR(150) NOT NULL,
  passing_year    SMALLINT NOT NULL,
  degree_hash     CHAR(64) NOT NULL,             -- keyed hash of university + enrolment no. (blocks re-use)
  id_type         ENUM('aadhaar','voter_id','pan','passport','driving_licence') NOT NULL,
  id_last4        CHAR(4) NOT NULL,              -- the full ID number is NEVER stored
  id_hash         CHAR(64) NOT NULL,             -- keyed hash of ID number (one person = one account)
  id_file         VARCHAR(80) NOT NULL,          -- encrypted file names, stored outside the web root
  degree_file     VARCHAR(80) NOT NULL,
  selfie_file     VARCHAR(80) NOT NULL,
  consent_at      DATETIME NOT NULL,
  registration_ip VARCHAR(45) NULL,
  review_note     VARCHAR(500) NULL,
  reviewed_by     INT UNSIGNED NULL,
  reviewed_at     DATETIME NULL,
  card_token      CHAR(32) NULL,                 -- public token printed in the QR of the digital ID
  UNIQUE KEY uq_id_hash (id_hash),
  UNIQUE KEY uq_degree_hash (degree_hash),
  UNIQUE KEY uq_card_token (card_token),
  CONSTRAINT fk_profile_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS otp_codes (
  id          INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id     INT UNSIGNED NOT NULL,
  channel     ENUM('email','phone') NOT NULL,
  code_hash   CHAR(64) NOT NULL,                 -- the code itself is never stored
  attempts    TINYINT UNSIGNED NOT NULL DEFAULT 0,
  used        TINYINT(1) NOT NULL DEFAULT 0,
  created_at  DATETIME NOT NULL,
  expires_at  DATETIME NOT NULL,
  KEY idx_user_channel (user_id, channel),
  CONSTRAINT fk_otp_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS tests (
  id            INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  title         VARCHAR(120) NOT NULL,
  track         VARCHAR(20) NOT NULL,
  duration_min  SMALLINT NOT NULL DEFAULT 15,
  num_questions SMALLINT NOT NULL DEFAULT 10,
  pass_percent  TINYINT NOT NULL DEFAULT 60,
  max_attempts  TINYINT NOT NULL DEFAULT 2,
  active        TINYINT(1) NOT NULL DEFAULT 1
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS questions (
  id       INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  track    VARCHAR(20) NOT NULL,
  body     VARCHAR(500) NOT NULL,
  opt_a    VARCHAR(300) NOT NULL,
  opt_b    VARCHAR(300) NOT NULL,
  opt_c    VARCHAR(300) NOT NULL,
  opt_d    VARCHAR(300) NOT NULL,
  correct  ENUM('a','b','c','d') NOT NULL,
  active   TINYINT(1) NOT NULL DEFAULT 1,
  KEY idx_track (track, active)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS test_attempts (
  id            INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id       INT UNSIGNED NOT NULL,
  test_id       INT UNSIGNED NOT NULL,
  started_at    DATETIME NOT NULL,
  deadline      DATETIME NOT NULL,               -- enforced on the server, not in the browser
  submitted_at  DATETIME NULL,
  question_ids  JSON NOT NULL,
  answers       JSON NULL,
  score         SMALLINT NULL,
  total         SMALLINT NOT NULL,
  percent       DECIMAL(5,2) NULL,
  tab_switches  SMALLINT NOT NULL DEFAULT 0,
  status        ENUM('in_progress','passed','failed','expired') NOT NULL DEFAULT 'in_progress',
  KEY idx_user_test (user_id, test_id),
  CONSTRAINT fk_att_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_att_test FOREIGN KEY (test_id) REFERENCES tests(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS selections (
  id             INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id        INT UNSIGNED NOT NULL,
  test_id        INT UNSIGNED NOT NULL,
  track          VARCHAR(20) NOT NULL,
  rank_no        INT UNSIGNED NOT NULL,
  score_percent  DECIMAL(5,2) NOT NULL,
  selected_by    INT UNSIGNED NOT NULL,
  created_at     DATETIME NOT NULL,
  UNIQUE KEY uq_user_track (user_id, track),
  CONSTRAINT fk_sel_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS trainings (
  id          INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  title       VARCHAR(150) NOT NULL,
  track       VARCHAR(20) NOT NULL,
  trainer_id  INT UNSIGNED NOT NULL,
  starts_on   DATE NOT NULL,
  location    VARCHAR(150) NOT NULL,
  capacity    SMALLINT NOT NULL,
  created_at  DATETIME NOT NULL,
  CONSTRAINT fk_tr_trainer FOREIGN KEY (trainer_id) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS training_enrollments (
  id           INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  training_id  INT UNSIGNED NOT NULL,
  user_id      INT UNSIGNED NOT NULL,
  status       ENUM('enrolled','completed','failed') NOT NULL DEFAULT 'enrolled',
  updated_at   DATETIME NOT NULL,
  UNIQUE KEY uq_training_user (training_id, user_id),
  CONSTRAINT fk_en_training FOREIGN KEY (training_id) REFERENCES trainings(id) ON DELETE CASCADE,
  CONSTRAINT fk_en_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS certifications (
  id            INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id       INT UNSIGNED NOT NULL,
  track         VARCHAR(20) NOT NULL,
  training_id   INT UNSIGNED NOT NULL,
  certified_by  INT UNSIGNED NOT NULL,           -- the trainer who takes responsibility
  issued_at     DATE NOT NULL,
  expires_at    DATE NOT NULL,
  revoked       TINYINT(1) NOT NULL DEFAULT 0,
  UNIQUE KEY uq_user_track (user_id, track),
  CONSTRAINT fk_cert_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS duties (
  id                INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  official_id       INT UNSIGNED NOT NULL,
  title             VARCHAR(150) NOT NULL,
  description       TEXT NOT NULL,
  track             VARCHAR(20) NOT NULL,
  state             VARCHAR(60) NOT NULL,
  district          VARCHAR(60) NOT NULL,
  start_date        DATE NOT NULL,
  end_date          DATE NOT NULL,
  slots             SMALLINT NOT NULL,
  pay_per_day       INT NOT NULL DEFAULT 0,
  eligible_degrees  VARCHAR(200) NULL,           -- NULL = any bachelor's degree
  min_age           TINYINT NOT NULL DEFAULT 18,
  max_age           TINYINT NOT NULL DEFAULT 60,
  status            ENUM('open','closed','completed') NOT NULL DEFAULT 'open',
  created_at        DATETIME NOT NULL,
  KEY idx_status_track (status, track),
  CONSTRAINT fk_duty_official FOREIGN KEY (official_id) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS duty_assignments (
  id          INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  duty_id     INT UNSIGNED NOT NULL,
  user_id     INT UNSIGNED NOT NULL,
  status      ENUM('applied','assigned','completed') NOT NULL DEFAULT 'applied',
  rating      TINYINT NULL,
  feedback    VARCHAR(300) NULL,
  created_at  DATETIME NOT NULL,
  UNIQUE KEY uq_duty_user (duty_id, user_id),
  CONSTRAINT fk_da_duty FOREIGN KEY (duty_id) REFERENCES duties(id) ON DELETE CASCADE,
  CONSTRAINT fk_da_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS flags (
  id               INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id          INT UNSIGNED NOT NULL,
  raised_by        INT UNSIGNED NULL,            -- NULL = raised automatically by the system
  duty_id          INT UNSIGNED NULL,
  reason           VARCHAR(500) NOT NULL,
  status           ENUM('open','removed','cleared') NOT NULL DEFAULT 'open',
  appeal_text      VARCHAR(1000) NULL,
  appeal_at        DATETIME NULL,
  appeal_decision  ENUM('granted','upheld') NULL,
  resolved_by      INT UNSIGNED NULL,
  resolved_at      DATETIME NULL,
  created_at       DATETIME NOT NULL,
  KEY idx_flag_status (status),
  CONSTRAINT fk_flag_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS audit_logs (
  id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  actor_id    INT UNSIGNED NULL,
  action      VARCHAR(60) NOT NULL,
  target      VARCHAR(80) NULL,
  detail      VARCHAR(300) NULL,
  ip          VARCHAR(45) NULL,
  created_at  DATETIME NOT NULL,
  KEY idx_audit_time (created_at)
) ENGINE=InnoDB;
