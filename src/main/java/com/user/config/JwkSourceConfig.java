package com.user.config;

import java.util.List;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.user.security.SigningKeyManager;

/**
 * JWKS 公钥源装配（spec: oidc-user-center「公钥与协议端点自描述发布」）。
 *
 * <p>公钥集由 {@link SigningKeyManager} 持有——轮换时新旧并存，验签方自行拉取。
 */
@Configuration
public class JwkSourceConfig {

    /**
     * 签名密钥管理器（单例，持有当前签发私钥与历史公钥）。
     *
     * @return 密钥管理器
     */
    @Bean
    public SigningKeyManager signingKeyManager() {
        return new SigningKeyManager();
    }

    /**
     * JWKS 公钥源：只暴露公钥材料，私钥不出本进程边界。
     *
     * @param keyManager 密钥管理器
     * @return 公钥源
     */
    @Bean
    public JWKSource<SecurityContext> jwkSource(SigningKeyManager keyManager) {
        return new JWKSource<SecurityContext>() {
            @Override
            public List<JWK> get(com.nimbusds.jose.jwk.JWKSelector selector,
                                 SecurityContext context) {
                return keyManager.signingJwkSet().getKeys();
            }
        };
    }
}
