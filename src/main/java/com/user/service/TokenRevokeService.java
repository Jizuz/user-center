package com.user.service;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;

import com.user.security.RefreshTokenCodec;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 令牌吊销与强制下线（spec: oidc-user-center「令牌吊销与封号即时生效」；design §4.5）。
 *
 * <p>三种动作：
 * <ul>
 *   <li>{@code revokeAccessToken}——访问令牌 jti 进 deny 黑名单（TTL=剩余有效期）；</li>
 *   <li>{@code revokeRefreshToken}——刷新白名单条目删除（该刷新令牌即刻不可用）；</li>
 *   <li>{@code forceLogout}——该用户全部活跃令牌吊销 + 刷新白名单清空 + AS 会话销毁。</li>
 * </ul>
 *
 * <p>封禁（{@code ban}）= 置 disabled + 强制下线——**封号即时性由此链路承接**
 * （消费方每请求查 deny 黑名单，无需再查用户表）。
 */
@Service
public class TokenRevokeService {

    private static final Logger log =
            LoggerFactory.getLogger(TokenRevokeService.class);

    private final StringRedisTemplate redisTemplate;
    private final JdbcTemplate jdbcTemplate;
    private final RefreshTokenCodec codec;
    /** 会话仓储（按主体名反查用户的活跃会话）——未装配 Spring Session 时为空。 */
    private final ObjectProvider<FindByIndexNameSessionRepository> sessionRepository;

    /**
     * 构造吊销服务。
     *
     * @param redisTemplate Redis 模板
     * @param jdbcTemplate JDBC 模板
     * @param codec 刷新令牌编解码
     * @param sessionRepository 会话仓储（可选——按主体名反查会话以销毁登录态）
     */
    public TokenRevokeService(StringRedisTemplate redisTemplate,
                              JdbcTemplate jdbcTemplate,
                              RefreshTokenCodec codec,
                              ObjectProvider<FindByIndexNameSessionRepository>
                                      sessionRepository) {
        this.redisTemplate = redisTemplate;
        this.jdbcTemplate = jdbcTemplate;
        this.codec = codec;
        this.sessionRepository = sessionRepository;
    }

    /**
     * 吊销访问令牌（写 deny 黑名单）。
     *
     * @param accessToken 访问令牌
     */
    public void revokeAccessToken(String accessToken) {
        if (accessToken == null || accessToken.isBlank()) {
            return;
        }
        com.user.security.AccessTokenClaims.Claims claims =
                com.user.security.AccessTokenClaims.parse(accessToken);
        if (claims == null) {
            // 解析不出 jti 时无法精确定位——不作处理（令牌本身已不可用或已过期）
            return;
        }
        Duration ttl = Duration.between(Instant.now(), claims.expiresAt());
        if (!ttl.isNegative() && !ttl.isZero()) {
            redisTemplate.opsForValue().set(
                    RedisRefreshWhitelistAuthorizationService.DENY_KEY_PREFIX + claims.jti(),
                    "1", ttl);
        }
    }

    /**
     * 吊销刷新令牌（删白名单条目）。
     *
     * @param refreshToken 刷新令牌
     */
    public void revokeRefreshToken(String refreshToken) {
        RefreshTokenCodec.Parsed parsed = codec.parse(refreshToken);
        if (parsed == null) {
            return;
        }
        redisTemplate.delete(
                RedisRefreshWhitelistAuthorizationService.REFRESH_KEY_PREFIX + parsed.jti());
    }

    /**
     * 强制下线：该用户全部活跃令牌吊销 + 登录会话销毁。
     *
     * @param uid 用户 id
     */
    public void forceLogout(long uid) {
        String indexKey = RedisRefreshWhitelistAuthorizationService.USER_TOKENS_KEY_PREFIX + uid;
        Map<Object, Object> active = redisTemplate.opsForHash().entries(indexKey);
        Instant now = Instant.now();
        for (Map.Entry<Object, Object> entry : active.entrySet()) {
            String jti = String.valueOf(entry.getKey());
            long expEpoch = Long.parseLong(String.valueOf(entry.getValue()));
            Duration ttl = Duration.between(now, Instant.ofEpochSecond(expEpoch));
            if (!ttl.isNegative() && !ttl.isZero()) {
                redisTemplate.opsForValue().set(
                        RedisRefreshWhitelistAuthorizationService.DENY_KEY_PREFIX + jti, "1", ttl);
            }
            // 刷新白名单同步清空——该用户的刷新令牌即刻不可用
            redisTemplate.delete(
                    RedisRefreshWhitelistAuthorizationService.REFRESH_KEY_PREFIX + jti);
        }
        redisTemplate.delete(indexKey);
        // 令牌吊销只断「API 访问」，登录会话仍在——强制下线必须连会话一并销毁，
        // 否则用户刷新页面即回到已登录态（spec: oidc-user-center「令牌吊销与封号即时生效」）。
        destroySessions(uid);
    }

    /**
     * 销毁该用户的全部登录会话。
     *
     * <p>会话主体名为 uid 字符串（门户登录时写入），据此反查并失效化。
     *
     * @param uid 用户 id
     */
    @SuppressWarnings({"rawtypes", "unchecked"})
    private void destroySessions(long uid) {
        FindByIndexNameSessionRepository repository =
                this.sessionRepository.getIfAvailable();
        if (repository == null) {
            // 未装配 Spring Session（如裁剪掉会话的上下文）——无会话可销毁
            return;
        }
        Map<String, Session> sessions =
                repository.findByPrincipalName(String.valueOf(uid));
        for (Session session : sessions.values()) {
            try {
                // Spring Session 的会话无 invalidate()——经仓储删除（连带清理索引）
                repository.deleteById(session.getId());
            } catch (RuntimeException e) {
                log.warn("销毁会话失败: uid={} sessionId={}", uid, session.getId(), e);
            }
        }
        if (!sessions.isEmpty()) {
            log.info("强制下线已销毁会话: uid={} count={}", uid, sessions.size());
        }
    }

    /**
     * 封禁用户：置 disabled + 强制下线（联动吊销其全部令牌）。
     *
     * @param uid 用户 id
     */
    @Transactional
    public void ban(long uid) {
        jdbcTemplate.update("UPDATE sys_user SET disabled = 1 WHERE id = ?", uid);
        forceLogout(uid);
    }

    /**
     * 解禁用户（置 disabled=0）。
     *
     * @param uid 用户 id
     */
    @Transactional
    public void unban(long uid) {
        jdbcTemplate.update("UPDATE sys_user SET disabled = 0 WHERE id = ?", uid);
    }
}
