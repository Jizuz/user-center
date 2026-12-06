package com.user.security;

import java.time.Instant;

import com.nimbusds.jwt.SignedJWT;

/**
 * 访问令牌声明读取（吊销 / 黑名单用）。
 *
 * <p>只解析声明、不验签——调用方（吊销链路）拿到的是本系统签发的令牌，
 * 令牌本身能被消费方验签；此处仅需取 {@code jti} 与 {@code exp} 以定位黑名单键与 TTL。
 */
public final class AccessTokenClaims {

    private AccessTokenClaims() {
    }

    /**
     * 读取访问令牌的 jti 与过期时间。
     *
     * @param accessToken 访问令牌
     * @return 声明；解析不出时返回 {@code null}
     */
    public static Claims parse(String accessToken) {
        if (accessToken == null || accessToken.isBlank()) {
            return null;
        }
        try {
            SignedJWT jwt = SignedJWT.parse(accessToken);
            String jti = jwt.getJWTClaimsSet().getJWTID();
            var expiration = jwt.getJWTClaimsSet().getExpirationTime();
            if (jti == null || expiration == null) {
                return null;
            }
            return new Claims(jti, expiration.toInstant());
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * 访问令牌声明。
     *
     * @param jti 令牌标识
     * @param expiresAt 过期时间
     */
    public record Claims(String jti, Instant expiresAt) {
    }
}
