# Spec Delta

## Purpose

定义用户中心的授权模型：角色、scope 字典与角色-scope 绑定构成的 RBAC 关系，scope 模板中用户维度占位符的插值规则，以及授权变更的三层生效策略（已签发令牌固化、续期重算、强制下线即时）。面向管理员（可视配置授权）与消费方（scope 命中判定）。

## ADDED Requirements

### Requirement: 授权模型为角色绑定 scope 模板

系统 SHALL 以「用户绑定角色、角色绑定 scope 模板」表达授权，并 SHALL 在签发访问令牌时把用户所绑角色的全部 scope 模板逐条插值后汇总为该用户的权限 scope 集合。

#### Scenario: 普通用户获得其角色对应的权限 scope

- **WHEN** 用户绑定「普通用户」角色并登录
- **THEN** 其访问令牌携带该角色绑定的全部 scope 模板插值结果

#### Scenario: 多角色用户的权限为各角色 scope 之并集

- **WHEN** 用户同时绑定两个角色
- **THEN** 其访问令牌携带两个角色 scope 插值结果的并集

#### Scenario: 知识库管理员额外获得知识库写 scope

- **WHEN** 用户绑定「知识库管理员」角色
- **THEN** 其访问令牌额外携带知识库写授权 scope，而普通用户不携带该 scope

#### Scenario: 未绑定任何角色的用户无授权 scope

- **WHEN** 用户未绑定任何角色
- **THEN** 其访问令牌的 scope 集合为空

### Requirement: scope 模板仅允许用户维度占位符

系统 SHALL 只允许 scope 模板中出现用户维度占位符，并在保存模板时拒绝其它形式的占位符，以防止模板注入。

#### Scenario: 用户维度占位符被替换为该用户的标识

- **WHEN** 含用户维度占位符的模板为用户 U 插值
- **THEN** 插值结果中的该占位符为 U 的用户标识

#### Scenario: 含其它占位符的模板被拒绝保存

- **WHEN** 管理员尝试保存一个含用户维度占位符之外占位符的 scope 模板
- **THEN** 系统拒绝保存并给出原因

#### Scenario: 插值后的重复 scope 被去重

- **WHEN** 同一用户的多个角色模板插值后产生重复的 scope
- **THEN** 最终 scope 集合中该 scope 只出现一次

### Requirement: scope 归属由用户授权决定而非客户端申请

系统 SHALL 以用户实际拥有的授权决定访问令牌的 scope 集合，SHALL NOT 因客户端在授权请求中申请而扩大该集合。

#### Scenario: 客户端申请超出用户授权的 scope 被忽略

- **WHEN** 客户端在授权请求中申请一个该用户未被授予的 scope
- **THEN** 签发的访问令牌不含该 scope

#### Scenario: 客户端申请用户已拥有的 scope 被授予

- **WHEN** 客户端申请一个该用户已被授予的 scope
- **THEN** 签发的访问令牌含该 scope

### Requirement: 授权变更三层生效

系统 SHALL 按三层策略使授权变更生效：已签发访问令牌的 scope 固化至其过期、刷新令牌兑换时实时重算授权、强制下线即时失效。

#### Scenario: 已签发令牌的 scope 固化至过期

- **WHEN** 用户角色被调整而其已签发访问令牌尚未过期
- **THEN** 该令牌仍携带调整前的 scope，直至其过期

#### Scenario: 续期时按当前授权重算 scope

- **WHEN** 用户角色已调整并使用刷新令牌续期
- **THEN** 新签发的访问令牌携带调整后的 scope

#### Scenario: 强制下线使授权变更即时可见

- **WHEN** 用户角色被调整并对其执行强制下线
- **THEN** 该用户旧令牌即刻不可用，重新登录后获得调整后的授权

### Requirement: 用户角色绑定可设过期时间

系统 SHALL 支持为用户的角色绑定设置过期时间，并在签发令牌时排除已过期的绑定。

#### Scenario: 已过期的角色绑定不参与授权

- **WHEN** 用户的某个角色绑定已过期并登录
- **THEN** 该角色绑定的 scope 不出现在其访问令牌中

#### Scenario: 未过期的角色绑定正常参与授权

- **WHEN** 用户的某个角色绑定尚未过期并登录
- **THEN** 该角色绑定的 scope 出现在其访问令牌中

### Requirement: 内置角色不可删除且模板停用即不签发

系统 SHALL 保护内置角色不被删除，并 SHALL 在 scope 模板被停用后不再把它签发到访问令牌。

#### Scenario: 删除内置角色被拒绝

- **WHEN** 管理员尝试删除内置角色
- **THEN** 系统拒绝删除并说明其为内置角色

#### Scenario: 停用的模板不再签发

- **WHEN** 某 scope 模板被停用后用户登录
- **THEN** 该模板对应的 scope 不出现在其访问令牌中
