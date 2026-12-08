package com.user.portal;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;

import com.user.service.SeedService;
import com.user.support.MySqlTestSupport;

/**
 * 登录即注册与统一失败口径测试
 * （spec: oidc-user-center「登录即注册语义与统一失败口径」；design §6.2）。
 */
@SpringBootTest
class UserAccountServiceTest extends MySqlTestSupport {

    @Autowired
    private UserAccountService accountService;

    @Autowired
    private SeedService seedService;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    /**
     * 清理用户与角色绑定（保留角色与 scope 字典）。
     */
    @BeforeEach
    void clean() {
        seedService.seed();
        jdbcTemplate.update("DELETE FROM sys_user_role");
        jdbcTemplate.update("DELETE FROM sys_user WHERE mobile <> 'admin'");
    }

    @Test
    @DisplayName("未注册手机号登录即建户")
    void unregisteredMobileIsRegisteredOnLogin() {
        AuthenticatedUser user = accountService.authenticateOrRegister("13800001234", "pass1234");

        assertThat(user.uid()).isPositive();
        assertThat(user.mobile()).isEqualTo("13800001234");
        assertThat(jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM sys_user WHERE mobile = '13800001234'", Integer.class))
                .isEqualTo(1);
    }

    @Test
    @DisplayName("建户姓名为「用户」+ 手机号后 4 位")
    void registeredUserNameFollowsConvention() {
        AuthenticatedUser user = accountService.authenticateOrRegister("13800001234", "pass1234");

        assertThat(user.name()).isEqualTo("用户1234");
        assertThat(jdbcTemplate.queryForObject(
                "SELECT name FROM sys_user WHERE mobile = '13800001234'", String.class))
                .isEqualTo("用户1234");
    }

    @Test
    @DisplayName("建户口令以 bcrypt 哈希存储（cost 12），不落明文")
    void passwordIsStoredAsBcryptHash() {
        accountService.authenticateOrRegister("13800001234", "pass1234");

        String hash = jdbcTemplate.queryForObject(
                "SELECT hash_pwd FROM sys_user WHERE mobile = '13800001234'", String.class);

        assertThat(hash).isNotEqualTo("pass1234").startsWith("$2");
    }

    @Test
    @DisplayName("非手机号账号且未注册：拒绝建户（40106），不产生垃圾账号")
    void unregisteredNonMobileAccountIsRejected() {
        var thrown = catchThrowable(
                () -> accountService.authenticateOrRegister("admin2", "pass1234"));

        assertThat(thrown).isInstanceOf(BadCredentialsException.class);
        assertThat(((BadCredentialsException) thrown).getBizCode())
                .as("账号格式非法须与凭据错误区分（40106）")
                .isEqualTo(40106);
        assertThat(jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM sys_user WHERE mobile = 'admin2'", Integer.class))
                .as("非法账号不得建户")
                .isZero();
    }

    @Test
    @DisplayName("已存在的系统账号（admin）可用非手机号账号名登录")
    void existingSystemAccountLogsInWithNonMobileName() {
        seedService.seed();

        var user = accountService.authenticateOrRegister("admin", "admin");

        assertThat(user.mobile()).isEqualTo("admin");
        assertThat(user.role()).isEqualTo("admin");
    }

    @Test
    @DisplayName("已存在账号口令正确则登录成功")
    void existingUserWithCorrectPasswordLogsIn() {
        accountService.authenticateOrRegister("13800001234", "pass1234");

        AuthenticatedUser user = accountService.authenticateOrRegister("13800001234", "pass1234");

        assertThat(user.mobile()).isEqualTo("13800001234");
        assertThat(jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM sys_user WHERE mobile = '13800001234'", Integer.class))
                .isEqualTo(1);
    }

    @Test
    @DisplayName("已存在账号口令错误一律 40105「手机号或密码错误」（不区分账号存在性）")
    void wrongPasswordYieldsUnifiedCredentialError() {
        accountService.authenticateOrRegister("13800001234", "pass1234");

        assertThatThrownBy(() -> accountService.authenticateOrRegister("13800001234", "wrong-pass"))
                .isInstanceOf(BadCredentialsException.class)
                .satisfies(e -> {
                    BadCredentialsException ex = (BadCredentialsException) e;
                    assertThat(ex.getBizCode()).isEqualTo(40105);
                    assertThat(ex.getMessage()).isEqualTo("手机号或密码错误");
                });
    }

    @Test
    @DisplayName("已封禁账号登录被拒，且口径与口令错误一致（不泄漏账号状态）")
    void disabledUserGetsSameUnifiedError() {
        accountService.authenticateOrRegister("13800001234", "pass1234");
        jdbcTemplate.update("UPDATE sys_user SET disabled = 1 WHERE mobile = '13800001234'");

        assertThatThrownBy(() -> accountService.authenticateOrRegister("13800001234", "pass1234"))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("手机号或密码错误");
    }

    @Test
    @DisplayName("登录后角色取自用户绑定（普通用户为 user）")
    void roleComesFromBinding() {
        AuthenticatedUser user = accountService.authenticateOrRegister("13800001234", "pass1234");

        assertThat(user.role()).isEqualTo(SeedService.ROLE_USER);
    }

    @Test
    @DisplayName("知识库管理员角色随绑定生效")
    void kbAdminRoleIsReflected() {
        Long roleId = jdbcTemplate.queryForObject(
                "SELECT id FROM sys_role WHERE code = ?", Long.class, SeedService.ROLE_KB_ADMIN);
        AuthenticatedUser created = accountService.authenticateOrRegister("13800001234", "pass1234");
        jdbcTemplate.update("INSERT INTO sys_user_role (user_id, role_id) VALUES (?, ?)",
                created.uid(), roleId);

        AuthenticatedUser user = accountService.authenticateOrRegister("13800001234", "pass1234");

        assertThat(user.role()).isEqualTo(SeedService.ROLE_KB_ADMIN);
    }

    @Test
    @DisplayName("预置管理员首登标记 must_change_pwd 随登录结果带出")
    void adminMustChangePasswordFlagIsExposed() {
        AuthenticatedUser admin = accountService.authenticateOrRegister("admin", "admin");

        assertThat(admin.mustChangePassword()).isTrue();
    }

    @Test
    @DisplayName("口令错误时不新建账号（不污染账本）")
    void failedLoginDoesNotCreateAccount() {
        accountService.authenticateOrRegister("13800001234", "pass1234");

        assertThatThrownBy(() -> accountService.authenticateOrRegister("13800001234", "nope"))
                .isInstanceOf(BadCredentialsException.class);

        assertThat(jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM sys_user WHERE mobile = '13800001234'", Integer.class))
                .isEqualTo(1);
    }
}
