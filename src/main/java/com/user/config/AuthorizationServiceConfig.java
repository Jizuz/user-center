package com.user.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;

/**
 * 授权记录持久化（design §4.6「多实例扩展设计」）。
 *
 * <p>授权码、令牌、授权记录落在**共享 MySQL**——否则授权码只存在于签发实例的
 * 内存里，「授权在实例 A 发起、令牌在实例 B 兑换」在负载均衡下必然失败。
 *
 * <p>对外只暴露一个 {@link OAuth2AuthorizationService} bean——它在 JDBC 授权服务
 * 之上叠加 Redis 刷新白名单与吊销语义（design §4.5）。
 */
@Configuration
public class AuthorizationServiceConfig {

    /**
     * 对外生效的授权服务：JDBC（共享库）+ Redis 刷新白名单 / 吊销黑名单。
     *
     * @param jdbcOperations JDBC 操作（应用数据源，user 库）
     * @param registeredClientRepository 客户端仓储（表为权威）
     * @param redisTemplate Redis 模板
     * @param codec 刷新令牌编解码
     * @return 授权服务
     */
    @Bean
    public OAuth2AuthorizationService authorizationService(
            org.springframework.jdbc.core.JdbcOperations jdbcOperations,
            org.springframework.security.oauth2.server.authorization.client
                    .RegisteredClientRepository registeredClientRepository,
            org.springframework.data.redis.core.StringRedisTemplate redisTemplate,
            com.user.security.RefreshTokenCodec codec) {
        OAuth2AuthorizationService jdbcService =
                new org.springframework.security.oauth2.server.authorization
                        .JdbcOAuth2AuthorizationService(jdbcOperations, registeredClientRepository);
        return new com.user.service.RedisRefreshWhitelistAuthorizationService(
                jdbcService, redisTemplate, codec);
    }
}
