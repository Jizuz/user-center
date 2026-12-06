package com.user.security.testtoken;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;

import com.user.service.RbacScopeService;

/**
 * 测试专用 grant 的装配（task 10.1 / 10.2；design D9）。
 *
 * <p><b>仅 {@code test} profile 生效</b>——生产 profile 下本配置类不被加载：
 * 既没有请求转换器接管 {@code grant_type}，也没有认证提供者签发令牌，
 * 即便外部知道 grant type 也无从调用（生产硬禁用）。
 *
 * <p>用法（e2e / 脚本）：
 * <pre>
 * POST /oauth/token
 *   grant_type=urn:user-center:params:oauth:grant-type:test-token
 *   mobile=13800000001
 *   client_id=chatte & client_secret=***
 * </pre>
 */
@Configuration
@Profile("test")
public class TestTokenConfig {

    /**
     * 请求转换器。
     *
     * @return 转换器
     */
    @Bean
    public TestTokenAuthenticationConverter testTokenAuthenticationConverter() {
        return new TestTokenAuthenticationConverter();
    }

    /**
     * 认证提供者。
     *
     * @param authorizationService 授权服务
     * @param tokenGenerator 令牌生成器
     * @param rbacScopeService RBAC scope 服务
     * @param jdbcTemplate 应用运行账号的 JDBC 模板
     * @return 提供者
     */
    @Bean
    public TestTokenAuthenticationProvider testTokenAuthenticationProvider(
            OAuth2AuthorizationService authorizationService,
            @org.springframework.beans.factory.annotation.Qualifier(
                    "authorizationServerTokenGenerator")
            OAuth2TokenGenerator<? extends org.springframework.security.oauth2.core.OAuth2Token>
                    tokenGenerator,
            RbacScopeService rbacScopeService,
            @org.springframework.beans.factory.annotation.Qualifier("jdbcTemplate")
            org.springframework.jdbc.core.JdbcTemplate jdbcTemplate) {
        return new TestTokenAuthenticationProvider(
                authorizationService, tokenGenerator, rbacScopeService, jdbcTemplate);
    }
}
