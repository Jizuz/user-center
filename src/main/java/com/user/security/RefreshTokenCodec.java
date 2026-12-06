package com.user.security;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

/**
 * 刷新令牌编解码（design §4.3：refresh 为用户中心私有 HS256 密钥签名的 JWT）。
 *
 * <p>claims：{@code uid} / {@code type=refresh} / {@code jti} / {@code iat} / {@code exp}。
 *
 * <p>该密钥**仅用户中心持有**，不经网关消费——刷新令牌的校验只在用户中心内部发生。
 */
public class RefreshTokenCodec {

    /** 令牌类型声明。 */
    public static final String TYPE = "refresh";

    private final byte[] secret;

    /**
     * 构造编解码器。
     *
     * @param secret HS256 密钥（用户中心私有）
     */
    public RefreshTokenCodec(byte[] secret) {
        this.secret = secret.clone();
    }

    /**
     * 签发刷新令牌。
     *
     * @param uid 用户 id
     * @param issuedAt 签发时间
     * @param expiresAt 过期时间
     * @return 令牌串（JWT）与 jti
     */
    public Issued sign(long uid, Instant issuedAt, Instant expiresAt) {
        String jti = UUID.randomUUID().toString();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .subject(String.valueOf(uid))
                .claim("uid", uid)
                .claim("type", TYPE)
                .jwtID(jti)
                .issueTime(Date.from(issuedAt))
                .expirationTime(Date.from(expiresAt))
                .build();
        try {
            SignedJWT jwt = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.HS256).type(com.nimbusds.jose.JOSEObjectType.JWT).build(),
                    claims);
            jwt.sign(new MACSigner(secret));
            return new Issued(jwt.serialize(), jti);
        } catch (Exception e) {
            throw new IllegalStateException("签发刷新令牌失败", e);
        }
    }

    /**
     * 解析刷新令牌（校验签名）。
     *
     * @param token 令牌串
     * @return 解析结果；签名非法或格式错误时返回 {@code null}
     */
    public Parsed parse(String token) {
        if (token == null || token.isBlank()) {
            return null;
        }
        try {
            SignedJWT jwt = SignedJWT.parse(token);
            if (!jwt.verify(new MACVerifier(secret))) {
                return null;
            }
            JWTClaimsSet claims = jwt.getJWTClaimsSet();
            Object uid = claims.getClaim("uid");
            if (!(uid instanceof Number number)) {
                return null;
            }
            return new Parsed(number.longValue(), claims.getJWTID(),
                    claims.getExpirationTime() == null ? null : claims.getExpirationTime().toInstant());
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * 签发结果。
     *
     * @param token 令牌串
     * @param jti 令牌标识
     */
    public record Issued(String token, String jti) {
    }

    /**
     * 解析结果。
     *
     * @param uid 用户 id
     * @param jti 令牌标识
     * @param expiresAt 过期时间
     */
    public record Parsed(long uid, String jti, Instant expiresAt) {
    }
}
