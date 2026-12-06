package com.user.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/**
 * 启动播种（幂等）。
 *
 * <p><b>为什么必须有</b>：部署后若没有角色 / scope 字典 / 客户端注册 / 管理员账号，
 * 登录与授权**全面不可用**（授权端点无客户端可登记、门户无管理员可登录）——
 * 播种是部署的**必要一环**，不能只靠人工执行脚本。
 *
 * <p>幂等：全部写入走「存在则更新、不存在则插入」，重复启动结果一致
 * （管理台改过角色 scope 后重启会被拉回基线——这是设计取舍，见 design §存储设计）。
 */
@Component
@Order(0)
public class SeedRunner implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(SeedRunner.class);

    private final SeedService seedService;

    /**
     * 构造启动播种器。
     *
     * @param seedService 种子服务
     */
    public SeedRunner(SeedService seedService) {
        this.seedService = seedService;
    }

    @Override
    public void run(ApplicationArguments args) {
        try {
            this.seedService.seed();
        } catch (RuntimeException e) {
            // 播种失败不静默：客户端/角色缺失会让登录与授权全面不可用，必须显式告警
            log.error("启动播种失败——角色 / scope 字典 / 客户端 / 管理员可能缺失，"
                    + "登录与授权将不可用", e);
            throw e;
        }
    }
}
