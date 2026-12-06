package com.user.service;

import java.time.Duration;
import java.time.Instant;

import com.user.security.AccessTokenClaims;
import com.user.security.RefreshTokenCodec;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;

/**
 * 带 Redis 刷新白名单的授权服务（design §4.5「Redis 键空间」、§4.6「多实例扩展设计」）。
 *
 * <p>在标准授权服务之上叠加三层语义：
 * <ol>
 *   <li><b>刷新白名单 {@code auth:refresh:{jti}}</b>——取值即消费（GETDEL 原子）：
 *       并发续期只有一次成功，其余 {@code invalid_grant}；</li>
 *   <li><b>强制轮换</b>——被消费过的刷新令牌再次出现时，本层签发新令牌替换之
 *       （Spring Authorization Server 1.3 的刷新流程会原样保留旧刷新令牌，
 *       靠本层保证「一换一废」）；</li>
 *   <li><b>吊销黑名单 {@code auth:deny:{jti}}</b>——被吊销 / 失效的访问令牌，
 *       消费方据此即时拒绝（TTL=剩余有效期）。</li>
 * </ol>
 */
public class RedisRefreshWhitelistAuthorizationService implements OAuth2AuthorizationService {

    /** 刷新白名单键前缀。 */
    public static final String REFRESH_KEY_PREFIX = "auth:refresh:";

    /** 已消费刷新令牌标记键前缀（用于识别「需轮换」）。 */
    public static final String REFRESH_USED_KEY_PREFIX = "auth:refresh:used:";

    /** 用户活跃令牌索引键前缀。 */
    public static final String USER_TOKENS_KEY_PREFIX = "auth:user_tokens:";

    /** 访问令牌吊销黑名单键前缀。 */
    public static final String DENY_KEY_PREFIX = "auth:deny:";

    private final OAuth2AuthorizationService delegate;
    private final StringRedisTemplate redisTemplate;
    private final RefreshTokenCodec codec;

    /**
     * 构造装饰器。
     *
     * @param delegate 底层授权服务（共享库）
     * @param redisTemplate Redis 模板
     * @param codec 刷新令牌编解码
     */
    public RedisRefreshWhitelistAuthorizationService(OAuth2AuthorizationService delegate,
                                                    StringRedisTemplate redisTemplate,
                                                    RefreshTokenCodec codec) {
        this.delegate = delegate;
        this.redisTemplate = redisTemplate;
        this.codec = codec;
    }

    @Override
    public void save(OAuth2Authorization authorization) {
        OAuth2Authorization toSave = rotateIfConsumed(authorization);
        delegate.save(toSave);
        registerActiveTokens(toSave);
        // 吊销端点的语义是「令牌失效后保存」——被失效的访问令牌须进 deny 黑名单
        denyInactiveAccessToken(toSave);
    }

    @Override
    public void remove(OAuth2Authorization authorization) {
        delegate.remove(authorization);
        revokeTokensOf(authorization);
    }

    @Override
    public OAuth2Authorization findById(String id) {
        return delegate.findById(id);
    }

    @Override
    public OAuth2Authorization findByToken(String token, OAuth2TokenType tokenType) {
        if (OAuth2TokenType.REFRESH_TOKEN.equals(tokenType)) {
            RefreshTokenCodec.Parsed parsed = codec.parse(token);
            if (parsed == null) {
                return null;
            }
            // GETDEL 原子消费：并发续期只有一次成功
            String uid = redisTemplate.opsForValue()
                    .getAndDelete(REFRESH_KEY_PREFIX + parsed.jti());
            if (uid == null) {
                return null;
            }
            // 标记「已消费」——下次保存同一令牌时强制轮换
            Duration ttl = parsed.expiresAt() == null
                    ? Duration.ofDays(7)
                    : Duration.between(Instant.now(), parsed.expiresAt());
            if (!ttl.isNegative() && !ttl.isZero()) {
                redisTemplate.opsForValue().set(REFRESH_USED_KEY_PREFIX + parsed.jti(), uid, ttl);
            }
        }
        return delegate.findByToken(token, tokenType);
    }

    /**
     * 若授权记录里的刷新令牌已被消费过，则签发新的替换之（强制轮换）。
     *
     * @param authorization 授权记录
     * @return 轮换后的授权记录；无需轮换时原样返回
     */
    private OAuth2Authorization rotateIfConsumed(OAuth2Authorization authorization) {
        OAuth2Authorization.Token<OAuth2RefreshToken> refreshToken = authorization.getRefreshToken();
        if (refreshToken == null || refreshToken.getToken() == null) {
            return authorization;
        }
        RefreshTokenCodec.Parsed parsed = codec.parse(refreshToken.getToken().getTokenValue());
        if (parsed == null) {
            return authorization;
        }
        Boolean consumed = redisTemplate.hasKey(REFRESH_USED_KEY_PREFIX + parsed.jti());
        if (!Boolean.TRUE.equals(consumed)) {
            return authorization;
        }
        // 旧令牌已消费——签发新令牌替换，并清除标记
        redisTemplate.delete(REFRESH_USED_KEY_PREFIX + parsed.jti());
        Instant issuedAt = Instant.now();
        Instant expiresAt = issuedAt.plus(Duration.ofDays(7));
        RefreshTokenCodec.Issued issued = codec.sign(parsed.uid(), issuedAt, expiresAt);
        return OAuth2Authorization.from(authorization)
                .refreshToken(new OAuth2RefreshToken(issued.token(), issuedAt, expiresAt))
                .build();
    }

    /**
     * 登记活跃令牌（刷新白名单 + 用户令牌索引）。
     *
     * @param authorization 授权记录
     */
    private void registerActiveTokens(OAuth2Authorization authorization) {
        OAuth2Authorization.Token<OAuth2RefreshToken> refreshToken = authorization.getRefreshToken();
        if (refreshToken == null || refreshToken.getToken() == null) {
            return;
        }
        // 失效的刷新令牌不得重新入白名单（否则吊销后仍可续期）
        if (!refreshToken.isActive()) {
            return;
        }
        RefreshTokenCodec.Parsed parsed = codec.parse(refreshToken.getToken().getTokenValue());
        if (parsed == null) {
            return;
        }
        Duration ttl = parsed.expiresAt() == null
                ? Duration.ofDays(7)
                : Duration.between(Instant.now(), parsed.expiresAt());
        if (ttl.isNegative() || ttl.isZero()) {
            return;
        }
        redisTemplate.opsForValue().set(REFRESH_KEY_PREFIX + parsed.jti(),
                String.valueOf(parsed.uid()), ttl);
        redisTemplate.opsForHash().put(USER_TOKENS_KEY_PREFIX + parsed.uid(), parsed.jti(),
                String.valueOf(parsed.expiresAt() == null ? 0L : parsed.expiresAt().getEpochSecond()));
    }

    /**
     * 把**已失效**的访问令牌写入 deny 黑名单。
     *
     * <p>吊销端点（{@code /oauth/revoke}）的语义是「把令牌置为失效后保存授权记录」，
     * 故 deny 黑名单在此登记——否则消费方无从得知令牌已被吊销。
     *
     * @param authorization 授权记录
     */
    private void denyInactiveAccessToken(OAuth2Authorization authorization) {
        OAuth2Authorization.Token<org.springframework.security.oauth2.core.OAuth2AccessToken>
                accessToken = authorization.getAccessToken();
        if (accessToken == null || accessToken.getToken() == null || accessToken.isActive()) {
            return;
        }
        AccessTokenClaims.Claims claims =
                AccessTokenClaims.parse(accessToken.getToken().getTokenValue());
        if (claims == null) {
            return;
        }
        Duration ttl = Duration.between(Instant.now(), claims.expiresAt());
        if (!ttl.isNegative() && !ttl.isZero()) {
            redisTemplate.opsForValue().set(DENY_KEY_PREFIX + claims.jti(), "1", ttl);
        }
    }

    /**
     * 撤销记录中的令牌：访问令牌进 deny 黑名单，刷新令牌出白名单。
     *
     * @param authorization 授权记录
     */
    private void revokeTokensOf(OAuth2Authorization authorization) {
        OAuth2Authorization.Token<OAuth2RefreshToken> refreshToken = authorization.getRefreshToken();
        if (refreshToken != null && refreshToken.getToken() != null) {
            RefreshTokenCodec.Parsed parsed = codec.parse(refreshToken.getToken().getTokenValue());
            if (parsed != null) {
                redisTemplate.delete(REFRESH_KEY_PREFIX + parsed.jti());
            }
        }
        OAuth2Authorization.Token<org.springframework.security.oauth2.core.OAuth2AccessToken>
                accessToken = authorization.getAccessToken();
        if (accessToken != null && accessToken.getToken() != null) {
            AccessTokenClaims.Claims claims =
                    AccessTokenClaims.parse(accessToken.getToken().getTokenValue());
            if (claims != null) {
                Duration ttl = Duration.between(Instant.now(), claims.expiresAt());
                if (!ttl.isNegative() && !ttl.isZero()) {
                    redisTemplate.opsForValue().set(DENY_KEY_PREFIX + claims.jti(), "1", ttl);
                }
            }
        }
    }
}
