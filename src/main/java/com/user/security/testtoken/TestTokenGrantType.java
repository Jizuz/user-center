package com.user.security.testtoken;

import org.springframework.security.oauth2.core.AuthorizationGrantType;

/**
 * 测试专用授权类型（task 10.2；design D9）。
 *
 * <p><b>仅 {@code test} profile 开启</b>——生产 profile 下该 grant 类型既不注册到
 * 客户端，也不会注册任何转换器 / 认证提供者：即便知道 grant type，也无从调用。
 *
 * <p>用途：签发域剥离后，Python 侧（YiBot 复核层）与 e2e / 脚本仍需构造
 * 「合法用户令牌」来验证验签与吊销复核链路——本 grant 是最小可行通道。
 */
public final class TestTokenGrantType {

    /** grant type 取值（自定义 URN，避开 RFC 标准类型域）。 */
    public static final String GRANT_TYPE_VALUE =
            "urn:user-center:params:oauth:grant-type:test-token";

    /** 授权类型（AS 侧使用）。 */
    public static final AuthorizationGrantType GRANT_TYPE =
            new AuthorizationGrantType(GRANT_TYPE_VALUE);

    private TestTokenGrantType() {
    }
}
