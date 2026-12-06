package com.user.security;

import java.time.Instant;

import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.stereotype.Component;

/**
 * 刷新令牌签发器（design §4.3）。
 *
 * <p>与 Spring Authorization Server 默认实现的**两处差异**：
 * <ol>
 *   <li><b>公共客户端也签发刷新令牌</b>——AS 1.3 默认不给公共客户端签发，
 *       而本方案的 SPA 客户端（无密钥、强制 PKCE）必须能续期；</li>
 *   <li>令牌为 <b>HS256 JWT</b>（用户中心私有密钥），claims 含
 *       {@code uid/type/jti/iat/exp}——不经网关消费。</li>
 * </ol>
 */
@Component
public class UserRefreshTokenGenerator implements OAuth2TokenGenerator<OAuth2RefreshToken> {

    private final RefreshTokenCodec codec;

    /**
     * 构造刷新令牌签发器。
     *
     * @param codec 刷新令牌编解码
     */
    public UserRefreshTokenGenerator(RefreshTokenCodec codec) {
        this.codec = codec;
    }

    @Override
    public OAuth2RefreshToken generate(OAuth2TokenContext context) {
        if (!OAuth2TokenType.REFRESH_TOKEN.equals(context.getTokenType())) {
            return null;
        }
        long uid = parseUid(context.getPrincipal() == null ? null : context.getPrincipal().getName());
        if (uid <= 0) {
            return null;
        }
        Instant issuedAt = Instant.now();
        Instant expiresAt = issuedAt.plus(
                context.getRegisteredClient().getTokenSettings().getRefreshTokenTimeToLive());

        RefreshTokenCodec.Issued issued = codec.sign(uid, issuedAt, expiresAt);
        return new OAuth2RefreshToken(issued.token(), issuedAt, expiresAt);
    }

    /**
     * 解析 uid。
     *
     * @param principalName 会话主体名
     * @return uid；解析不出时返回 {@code -1}
     */
    private static long parseUid(String principalName) {
        if (principalName == null || principalName.isBlank()) {
            return -1L;
        }
        try {
            return Long.parseLong(principalName);
        } catch (NumberFormatException e) {
            return -1L;
        }
    }
}
