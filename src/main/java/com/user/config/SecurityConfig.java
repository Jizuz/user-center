package com.user.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.util.matcher.AntPathRequestMatcher;

/**
 * AS 安全过滤链装配（spec: oidc-user-center）。
 *
 * <p>协议端点由 Spring Authorization Server 装配；本类负责把标准端点挂进过滤链，
 * 并把「未登录 → 302 登录门户」的行为接上统一登录入口。
 *
 * <p>端点对外路径采用 OAuth2 标准命名（{@code /oauth/*}），由网关按 {@code /oauth/**} 直通限流路由。
 */
@Configuration
public class SecurityConfig {

    /** 对外暴露的协议端点前缀（OAuth2 标准命名）。 */
    public static final String AUTHORIZATION_ENDPOINT = "/oauth/authorize";
    public static final String TOKEN_ENDPOINT = "/oauth/token";
    public static final String REVOKE_ENDPOINT = "/oauth/revoke";
    public static final String LOGOUT_ENDPOINT = "/oauth/logout";
    public static final String USERINFO_ENDPOINT = "/oauth/userinfo";
    public static final String JWKS_ENDPOINT = "/.well-known/jwks.json";
    /** OIDC 发现文档路径（Spring Authorization Server 固定，不可配置）。 */
    public static final String OIDC_METADATA_ENDPOINT = "/.well-known/openid-configuration";

    /**
     * AS 过滤链：标准协议端点。优先级高于业务过滤链（{@link Order} 更小）。
     *
     * @param httpSecurity 安全构建器
     * @param settings AS 端点设置
     * @return 过滤链
     * @throws Exception 配置异常
     */
    @Bean
    @Order(1)
    public SecurityFilterChain authorizationServerSecurityFilterChain(
            HttpSecurity httpSecurity,
            AuthorizationServerSettings settings,
            RegisteredClientRepository registeredClientRepository,
            org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
                    authorizationService,
            com.user.security.RefreshTokenCodec refreshTokenCodec,
            com.user.security.UserTokenCustomizer tokenCustomizer,
            @org.springframework.beans.factory.annotation.Qualifier(
                    "authorizationServerTokenGenerator")
            org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator<
                    ? extends org.springframework.security.oauth2.core.OAuth2Token> tokenGenerator,
            org.springframework.beans.factory.ObjectProvider<
                    com.user.security.testtoken.TestTokenAuthenticationConverter>
                    testTokenConverter,
            org.springframework.beans.factory.ObjectProvider<
                    com.user.security.testtoken.TestTokenAuthenticationProvider>
                    testTokenProvider,
            @org.springframework.beans.factory.annotation.Value(
                    "${user-center.portal-ui-url:}") String portalUiUrl,
            com.nimbusds.jose.jwk.source.JWKSource<com.nimbusds.jose.proc.SecurityContext> jwkSource)
            throws Exception {

        OAuth2AuthorizationServerConfigurer authorizationServerConfigurer =
                new OAuth2AuthorizationServerConfigurer();

        httpSecurity
                .securityMatcher(authorizationServerConfigurer.getEndpointsMatcher())
                .with(authorizationServerConfigurer, configurer -> {
                    configurer.authorizationServerSettings(settings);
                    configurer.registeredClientRepository(registeredClientRepository);
                    // 令牌生成链由 {@link #authorizationServerTokenGenerator} 统一装配
                    // （access / id_token 走 JWT-RS256，refresh 走自定义签发器）——
                    // 测试专用 grant 也复用同一实例，避免两套签发口径
                    // 测试专用 grant（仅 test profile 存在这两个 bean——生产 profile
                    // 取不到，通道硬禁用；见 design D9）
                    // 公共客户端续期：AS 1.3.2 内置 provider 对公共客户端强制要求
                    // code_verifier（授权码流专用）→ 公共客户端无法续期。
                    // 自定义 provider 只接管续期（凭 refresh_token 认证），
                    // 授权码流仍走内置 provider 的完整 PKCE 校验。
                    configurer.clientAuthentication(clientAuthentication ->
                            clientAuthentication.authenticationConverter(
                                    new com.user.security.PublicClientRefreshAuthenticationConverter())
                            .authenticationProvider(
                                    new com.user.security.PublicClientRefreshAuthenticationProvider(
                                            registeredClientRepository)));
                    configurer.tokenEndpoint(tokenEndpoint -> {
                        com.user.security.testtoken.TestTokenAuthenticationConverter converter =
                                testTokenConverter.getIfAvailable();
                        if (converter != null) {
                            tokenEndpoint.accessTokenRequestConverter(converter);
                        }
                        com.user.security.testtoken.TestTokenAuthenticationProvider provider =
                                testTokenProvider.getIfAvailable();
                        if (provider != null) {
                            tokenEndpoint.authenticationProvider(provider);
                        }
                    });
                    configurer.tokenGenerator(tokenGenerator);
                    // JWKSource 由 AS 从上下文自动取用（OAuth2ConfigurerUtils.getJwkSource）
                    configurer.oidc(oidc -> oidc
                            // 登出回跳白名单守卫：白名单外「完成登出但拒绝跳转」
                            // （spec: oidc-user-center「登出跳转地址不在白名单被拒绝跳转」）
                            .logoutEndpoint(logout -> logout.logoutRequestConverter(
                                    new com.user.security.PostLogoutRedirectGuard(
                                            authorizationService, registeredClientRepository))));
                })
                .exceptionHandling(e -> e.authenticationEntryPoint(
                        com.user.portal.LoginPortalEntryPoint.withDefaultCache(portalUiUrl)))
                // 令牌 / 吊销端点为非浏览器调用（SPA 后端通道），一律豁免 CSRF
                .csrf(c -> c.ignoringRequestMatchers(TOKEN_ENDPOINT, REVOKE_ENDPOINT))
                // 令牌 / 吊销 / 内省端点是**客户端认证**保护的 API，不要求用户会话——
                // 公共客户端（SPA，无密钥）无客户端认证态，否则会被授权过滤器拦成重定向
                .authorizeHttpRequests(a -> a
                        .requestMatchers(TOKEN_ENDPOINT, REVOKE_ENDPOINT, "/oauth/introspect")
                        .permitAll()
                        .anyRequest().authenticated());

        return httpSecurity.build();
    }

    /**
     * 令牌生成链（access / id_token 走 JWT-RS256，refresh 走自定义签发器）。
     *
     * <p><b>注意</b>：覆写 tokenGenerator 后 AS <b>不再</b>自动把令牌定制器挂上，
     * 必须自行 {@code setJwtCustomizer}——否则 uid/mobile/role/scopes 等自定义 claims
     * 全部丢失（消费契约即破，见 design D20）。
     *
     * @param jwkSource 公钥源
     * @param tokenCustomizer 令牌定制器
     * @param refreshTokenCodec 刷新令牌编解码
     * @return 令牌生成器
     */
    @Bean("authorizationServerTokenGenerator")
    public org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator<
            ? extends org.springframework.security.oauth2.core.OAuth2Token>
            authorizationServerTokenGenerator(
            com.nimbusds.jose.jwk.source.JWKSource<com.nimbusds.jose.proc.SecurityContext> jwkSource,
            com.user.security.UserTokenCustomizer tokenCustomizer,
            com.user.security.RefreshTokenCodec refreshTokenCodec) {
        org.springframework.security.oauth2.server.authorization.token.JwtGenerator jwtGenerator =
                new org.springframework.security.oauth2.server.authorization.token.JwtGenerator(
                        new org.springframework.security.oauth2.jwt.NimbusJwtEncoder(jwkSource));
        jwtGenerator.setJwtCustomizer(tokenCustomizer);
        return new org.springframework.security.oauth2.server.authorization.token
                .DelegatingOAuth2TokenGenerator(
                jwtGenerator,
                new org.springframework.security.oauth2.server.authorization.token
                        .OAuth2AccessTokenGenerator(),
                new com.user.security.UserRefreshTokenGenerator(refreshTokenCodec));
    }

    /**
     * 业务侧过滤链：管理接口、门户与健康检查。
     *
     * @param httpSecurity 安全构建器
     * @return 过滤链
     * @throws Exception 配置异常
     */
    @Bean
    @Order(2)
    public SecurityFilterChain applicationSecurityFilterChain(
            HttpSecurity httpSecurity,
            org.springframework.security.oauth2.server.resource.authentication
                    .JwtAuthenticationConverter adminJwtAuthenticationConverter,
            com.user.admin.MustChangePasswordFilter mustChangePasswordFilter) throws Exception {

        httpSecurity
                .authorizeHttpRequests(a -> a
                        // 公开端点：健康检查 / 指标（内网隔离，不经网关外暴）
                        .requestMatchers("/actuator/health", "/actuator/info", "/actuator/prometheus")
                        .permitAll()
                        // 登录门户提交（建立 AS 会话）
                        .requestMatchers(new AntPathRequestMatcher("/portal/**")).permitAll()
                        // 管理面：Bearer 访问令牌 + 管理 scope 判定（方法级 @PreAuthorize）
                        .requestMatchers("/admin/**").authenticated()
                        .anyRequest().authenticated())
                // 管理面以 Bearer 访问令牌认证（管理台自身也是 OIDC RP）——
                // 权限来自令牌 scopes，不依赖网关注入的身份头（用户中心自证）
                .oauth2ResourceServer(oauth2 -> oauth2
                        .jwt(jwt -> jwt.jwtAuthenticationConverter(adminJwtAuthenticationConverter))
                        .authenticationEntryPoint(this::writeUnauthenticated))
                // 门户提交依赖「同源 + SameSite=Lax 会话 Cookie」双保险（design §9.3），
                // 不依赖 CSRF token；协议端点为非浏览器调用，一律豁免
                // 首登强制改密拦截：必须在令牌认证之后才能拿到调用者——
                .addFilterAfter(mustChangePasswordFilter,
                        org.springframework.security.oauth2.server.resource.web.authentication
                                .BearerTokenAuthenticationFilter.class)
                .csrf(c -> c.ignoringRequestMatchers(
                        TOKEN_ENDPOINT, REVOKE_ENDPOINT, "/portal/**", "/admin/**"))
                // 未认证 / 权限不足一律回业务包装（与门户 40105 同族的统一口径）
                .exceptionHandling(e -> e
                        .authenticationEntryPoint(this::writeUnauthenticated)
                        .accessDeniedHandler(this::writeForbidden));
                // 注：/oauth/logout 由 AS 的 OIDC 登出端点独占（@Order(1) 过滤链）——
                // 此处不再挂 Spring Security 的 logout 过滤器，避免同一路径两套实现
                // （前者带回跳白名单校验，后者不带）。
                // 注：业务侧**不挂 formLogin**——AS 登录入口唯一（design D1），
                // 门户提交走 /portal/login，不存在第二条密码直连通道。

        return httpSecurity.build();
    }

    /**
     * 未认证 → 401 业务包装。
     *
     * @param request 当前请求
     * @param response 响应
     * @param ex 异常
     * @throws IOException 写响应失败
     */
    private void writeUnauthenticated(jakarta.servlet.http.HttpServletRequest request,
                                      jakarta.servlet.http.HttpServletResponse response,
                                      org.springframework.security.core.AuthenticationException ex)
            throws java.io.IOException {
        writeBusiness(response, 401,
                com.user.admin.BizCode.UNAUTHENTICATED, "未认证或令牌无效", request);
    }

    /**
     * 权限不足 → 403 业务包装。
     *
     * @param request 当前请求
     * @param response 响应
     * @param ex 异常
     * @throws IOException 写响应失败
     */
    private void writeForbidden(jakarta.servlet.http.HttpServletRequest request,
                                jakarta.servlet.http.HttpServletResponse response,
                                org.springframework.security.access.AccessDeniedException ex)
            throws java.io.IOException {
        writeBusiness(response, 403,
                com.user.admin.BizCode.FORBIDDEN, "管理权限不足", request);
    }

    /**
     * 写业务包装响应。
     *
     * @param response 响应
     * @param status HTTP 状态
     * @param code 业务码
     * @param msg 提示
     * @param request 当前请求
     * @throws IOException 写响应失败
     */
    private void writeBusiness(jakarta.servlet.http.HttpServletResponse response, int status,
                               int code, String msg,
                               jakarta.servlet.http.HttpServletRequest request)
            throws java.io.IOException {
        response.setStatus(status);
        response.setCharacterEncoding(java.nio.charset.StandardCharsets.UTF_8.name());
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write(new com.fasterxml.jackson.databind.ObjectMapper()
                .writeValueAsString(com.user.api.ApiResponse.fail(code, msg, request)));
    }

    /**
     * AS 端点设置：对外端点路径与签发者。
     *
     * @param issuer 签发者标识（从配置读取）
     * @return 端点设置
     */
    @Bean
    public AuthorizationServerSettings authorizationServerSettings(
            @org.springframework.beans.factory.annotation.Value(
                    "${spring.security.oauth2.authorizationserver.issuer}") String issuer) {
        return AuthorizationServerSettings.builder()
                .authorizationEndpoint(AUTHORIZATION_ENDPOINT)
                .tokenEndpoint(TOKEN_ENDPOINT)
                .tokenRevocationEndpoint(REVOKE_ENDPOINT)
                .tokenIntrospectionEndpoint("/oauth/introspect")
                .jwkSetEndpoint(JWKS_ENDPOINT)
                .oidcUserInfoEndpoint(USERINFO_ENDPOINT)
                .oidcLogoutEndpoint(LOGOUT_ENDPOINT)
                .issuer(issuer)
                .build();
    }

    /**
     * 客户端仓储——以 {@code sys_client} 表为权威来源（任务 2.9）。
     *
     * <p>管理台改 redirect_uri / PKCE 开关后**立即对授权端点生效**，无需重启。
     *
     * @param repository 基于表的客户端仓储
     * @return 客户端仓储
     */
    @Bean
    public RegisteredClientRepository registeredClientRepository(
            com.user.repository.SysClientRegisteredClientRepository repository) {
        return repository;
    }

    /**
     * 刷新令牌编解码（HS256，用户中心私有密钥——不经网关消费）。
     *
     * @return 编解码器
     */
    @Bean
    public com.user.security.RefreshTokenCodec refreshTokenCodec() {
        String secret = System.getenv().getOrDefault("USER_CENTER_REFRESH_SECRET", "");
        if (secret.isBlank()) {
            // 未配置时用固定开发密钥——生产必须经环境变量注入
            secret = "dev-only-refresh-secret-change-me";
        }
        return new com.user.security.RefreshTokenCodec(
                secret.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    /**
     * 请求缓存——保存待续的授权请求，门户登录成功后据此续签。
     *
     * @return 请求缓存
     */
    @Bean
    public org.springframework.security.web.savedrequest.RequestCache requestCache() {
        return new org.springframework.security.web.savedrequest.HttpSessionRequestCache();
    }

    /**
     * 会话认证策略——登录成功后更换会话 id（防会话固定）。
     *
     * @return 会话认证策略
     */
    @Bean
    public org.springframework.security.web.authentication.session.SessionAuthenticationStrategy
            sessionAuthenticationStrategy() {
        return new org.springframework.security.web.authentication.session
                .ChangeSessionIdAuthenticationStrategy();
    }

    /**
     * 安全上下文仓储——把认证态持久化到会话（门户登录后授权端点据此识别已登录用户）。
     *
     * @return 上下文仓储
     */
    @Bean
    public org.springframework.security.web.context.HttpSessionSecurityContextRepository
            securityContextRepository() {
        return new org.springframework.security.web.context.HttpSessionSecurityContextRepository();
    }

    /**
     * 密码编码器（bcrypt cost 12，与 design D7 一致）。
     *
     * @return 密码编码器
     */
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12);
    }
}
