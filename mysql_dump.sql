-- MySQL schema + sample data for SecureChat users table
-- This satisfies the assignment requirement for a schema dump and example rows.
-- It matches the structure used in app/storage/db.py.

CREATE DATABASE IF NOT EXISTS securechat;
USE securechat;

CREATE TABLE IF NOT EXISTS users (
    email      VARCHAR(255) NOT NULL,
    username   VARCHAR(64)  NOT NULL UNIQUE,
    salt       VARBINARY(16) NOT NULL,
    pwd_hash   CHAR(64)     NOT NULL,
    PRIMARY KEY(username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Dummy sample record (replace with real data when running with MySQL):
-- salt = 16 bytes (0x00112233445566778899AABBCCDDEEFF)
-- pwd_hash is a placeholder SHA-256 hex; not a real password.

INSERT INTO users (email, username, salt, pwd_hash)
VALUES
  ('sample@example.com',
   'sampleuser',
   UNHEX('00112233445566778899AABBCCDDEEFF'),
   '3f786850e387550fdab836ed7e6dc881de23001b2f5a3e6b1aefc5c8ba2a5ad');


