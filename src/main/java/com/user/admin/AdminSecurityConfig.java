package com.user.admin;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import com.nimbusds.jose.proc.SecurityContext;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;

/**
 * 管理面安全装配（spec: user-center-admin「管理操作按管理权限判定」）。
 *
 * <p>管理接口以 <b>Bearer 访问令牌</b>认证（管理台自身也是 OIDC RP）——
 * 与网关「{@code /admin/**} 走 auth 模式」一致；管理权限由令牌里的 scopes 判定，
 * 不依赖网关注入的身份头（用户中心自证，避免越权面外扩）。
 *
 * <p>权限表达：访问令牌的 {@code scopes}（数组）/ {@code scope}（标准空白分隔声明）
 * → 权限 {@code SCOPE_<scope>}；控制器以
 * {@code @PreAuthorize("hasAuthority('SCOPE_admin:user:read')")} 逐接口声明所需权限。
 */
@Configuration
@EnableMethodSecurity
public class AdminSecurityConfig {

    /**
     * 令牌解码器——复用本仓 JWKS（与管理面同源，无需任何共享密钥）。
     *
     * @param jwkSource 公钥源
     * @return 令牌解码器
     */
    @Bean
    public JwtDecoder jwtDecoder(
            com.nimbusds.jose.jwk.source.JWKSource<SecurityContext> jwkSource,
            org.springframework.security.oauth2.server.authorization.settings
                    .AuthorizationServerSettings settings) {
        // 用本仓 JWKS 直接验签——不回调 HTTP 取公钥（管理面与签发端同进程同源）
        com.nimbusds.jwt.proc.DefaultJWTProcessor<SecurityContext> processor =
                new com.nimbusds.jwt.proc.DefaultJWTProcessor<>();
        processor.setJWSKeySelector(new com.nimbusds.jose.proc.JWSVerificationKeySelector<>(
                com.nimbusds.jose.JWSAlgorithm.RS256, jwkSource));
        NimbusJwtDecoder decoder = new NimbusJwtDecoder(processor);
        decoder.setJwtValidator(org.springframework.security.oauth2.jwt.JwtValidators
                .createDefaultWithIssuer(settings.getIssuer()));
        return decoder;
    }

    /**
     * 令牌 → 权限转换器。
     *
     * <p>优先读既有消费契约里的 {@code scopes}（数组），回退读标准 {@code scope}
     * （空白分隔）——两者同源（design §4.3），取其一即可。
     *
     * @return 转换器
     */
    @Bean
    public JwtAuthenticationConverter adminJwtAuthenticationConverter() {
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(new ScopeAuthoritiesConverter());
        return converter;
    }

    /**
     * scope → {@code SCOPE_*} 权限转换器。
     */
    static class ScopeAuthoritiesConverter
            implements Converter<Jwt, Collection<GrantedAuthority>> {

        @Override
        public Collection<GrantedAuthority> convert(Jwt jwt) {
            List<GrantedAuthority> authorities = new ArrayList<>();
            Object scopes = jwt.getClaims().get("scopes");
            if (scopes instanceof Collection<?> list) {
                for (Object scope : list) {
                    add(authorities, String.valueOf(scope));
                }
            }
            String scopeClaim = jwt.getClaimAsString("scope");
            if (scopeClaim != null) {
                for (String scope : scopeClaim.split("\\s+")) {
                    add(authorities, scope);
                }
            }
            return authorities;
        }

        /**
         * 追加一条权限。
         *
         * @param authorities 权限集合
         * @param scope scope 值
         */
        private void add(List<GrantedAuthority> authorities, String scope) {
            if (scope == null || scope.isBlank()) {
                return;
            }
            String authority = scope.startsWith("SCOPE_") ? scope : "SCOPE_" + scope;
            if (authorities.stream().noneMatch(a -> authority.equals(a.getAuthority()))) {
                authorities.add(new SimpleGrantedAuthority(authority));
            }
        }
    }
}
