-- sys_client 增补 client_secret 列
--
-- 技改方案 §5.1 的 sys_client DDL 未含密钥列，但 §9 红线允许「仅允许关闭 PKCE 于
-- 机密型服务端 client」——机密客户端必须有密钥，否则关闭 PKCE 即等于任何人可冒充。
-- 故增补该列：空串表示公共客户端（SPA，强制 PKCE），非空表示机密客户端。
ALTER TABLE sys_client
  ADD COLUMN client_secret VARCHAR(200) NOT NULL DEFAULT '' COMMENT '机密客户端密钥；空=公共客户端';

