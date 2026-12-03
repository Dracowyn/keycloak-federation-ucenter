# Keycloak Federation for UCenter

将 Discuz! / UCenter 用户按需迁移到 Keycloak 的 User Storage SPI 插件。

## 特性与兼容性

- **按需迁移**：按用户名、邮箱或手机号查找用户时自动创建本地资料，同步用户名、邮箱和 `ucenter-uid`；UCenter 1.7.0+ 支持同步手机号。不会自动合并已存在的同名本地账号。
- **Discuz 改名**：已迁移的用户在 Discuz 改名后，插件按 `ucenter-uid` 找回原来的 Keycloak 账号，Keycloak 用户名仍是迁移时的旧名，插件不会改它。找回要求同一 uid 在本地只有一个本组件的账号，有多个时一律找不到。新名没被其他本地账号占用时，用新用户名、邮箱或手机号（开启手机号同步时）都能找到原账号；新名已被其他本地账号占用时，Keycloak 先在本地命中那个账号，用新名登录的请求到不了插件，只能用旧名、邮箱或手机号。副作用：改名后的新名不能再在 Keycloak 注册，管理员也不能用它新建用户，会被判为重名。
- **冲突策略**：Realm 禁止重复邮箱时，邮箱已被本地账户占用的 UCenter 用户不会被迁移（请用原账号登录）；同一邮箱对应多个 UCenter 用户时无法用邮箱登录，需改用用户名。
- **Discuz! / UCenter**：支持 Discuz!X3.4（UCenter < 1.7.0）和 Discuz!X3.5（UCenter ≥ 1.7.0）。
- **运行环境**：编译和运行均需 **Java 21+**（不再支持 Java 17）；基于 Keycloak 26.8.2 构建，已在 Keycloak 26.8.1 + Java 21 下验证主要认证流程。

## 构建与安装

1. **打包**（需 JDK 21+、Maven 3.6.3+）：

   ```bash
   mvn package
   ```

   产物位于 `target/keycloak-federation-ucenter-<版本号>.jar`。

2. **部署到 Keycloak**：

   将插件 JAR 复制到 Keycloak 的 `providers/` 目录。

   > **关于依赖**：本插件为 thin JAR，**不包含**连接池和 MySQL JDBC 驱动，直接复用 Keycloak 26.x 自带的 Agroal 与驱动。Keycloak 仅在自身数据库为 MySQL（`db=mysql`）时才会加载自带的 MySQL 驱动；如果 Keycloak 使用其他数据库（包括默认的 `dev-file`），需手动将 MySQL Connector/J JAR 一并放入 `providers/`。

3. **配置组件**：

   重启 Keycloak，进入管理台 **User Federation → Add provider → ucenter**，填写 UCenter 数据库连接与表前缀（默认 `uc_`）。

4. **检查 User Profile 的 `lastName`**：

   Keycloak 26 默认的 User Profile 要求填写 `lastName`，而插件即时迁移只写入 `firstName`（值为用户名）。在 Keycloak 26.8.2 中验证：迁移用户浏览器登录时会被引导到补全资料页面（`VERIFY_PROFILE`）；直接授权（Direct Grant）登录返回 400 `invalid_grant`（"Account is not fully set up"），补全资料之前一直无法用直接授权登录。处理办法：在 **Realm settings → User profile** 中取消 `lastName` 的必填；或者接受用户首次登录时补全资料，但补全之前直接授权客户端无法登录。

## 数据库连接配置

JDBC URL 示例：

```text
jdbc:mysql://localhost:3306/ucenter?sslMode=VERIFY_IDENTITY&serverTimezone=GMT%2B8&characterEncoding=UTF-8
```

> 本地测试或旧环境兼容可临时使用 `useSSL=false`，但口令哈希和用户资料会以明文传输。生产环境请启用 TLS 并校验证书（如 `sslMode=VERIFY_IDENTITY`，证书需受 JVM 信任库信任），避免使用 `allowPublicKeyRetrieval=true`。

### URL 与表前缀校验规则

保存配置时会按白名单严格校验，不合规会直接拒绝并提示具体问题：

- **协议与驱动**：必须以 `jdbc:mysql://` 开头，插件固定使用 MySQL Connector/J 建连，拒绝 `jdbc:mysql:loadbalance:`、`jdbc:mysql+srv:` 及其他数据库 URL。
- **主机**：仅支持 `host` 或 `host:port`（多主机用逗号分隔），不能在 URL 中包含用户名/密码，不接受 `[...]`、`(key=value)`、`address=(...)`。IPv6 地址请改用主机名。
- **库名**：必填，仅允许字母、数字、`_`、`$`、`-`。
- **表前缀**：可为空，仅允许字母、数字、`_`，最长 32 字符。
- **允许的查询参数**（不区分大小写，不可重复，参数名不可 `%` 编码）：
  `useSSL`、`sslMode`、`requireSSL`、`verifyServerCertificate`、`allowPublicKeyRetrieval`、`tlsVersions`、`serverTimezone`、`connectionTimeZone`、`characterEncoding`、`useUnicode`、`connectTimeout`、`socketTimeout`、`tcpKeepAlive`、`autoReconnect`。其余 Connector/J 参数（如可读取本地文件的参数）一律拒绝。
- **默认超时**：未指定 `connectTimeout` / `socketTimeout` 时，插件默认分别设为 10 秒和 30 秒。Connector/J 对参数名区分大小写，书写时请按上述规范大小写，否则驱动会忽略该参数。

## 密码模式

由 **Sync Users to UCenter** 控制：

| 模式 | 配置状态 | 登录验证 | 修改密码 |
| :--- | :--- | :--- | :--- |
| **一次性迁移** | 关闭（默认） | 本地无密码时校验 UCenter 并保存本地密码；此后只认本地密码 | 仅修改 Keycloak，两边互不影响 |
| **完全同步** | 开启 | 每次登录都校验 UCenter，不保存本地密码；源端不可用或用户不存在时拒绝登录 | 同步写回 UCenter，写回失败则报错 |

- 两种模式都会保留联邦链接，**迁移后仍需保持该 Provider 启用**。
- 密码校验算法按用户记录自动判断：非空 `salt` 使用旧版 MD5，空 `salt` 使用 BCrypt。

## 配置项

| 管理台配置项 | 默认值 | 说明 |
| :--- | :--- | :--- |
| **JDBC URL** | — | UCenter 数据库连接串，受上述白名单约束 |
| **Database User / Password** | `root` / 空 | UCenter 数据库账号与密码 |
| **Table Prefix** | `uc_` | UCenter 表前缀 |
| **Sync Users to UCenter** | 关闭 | 控制一次性迁移或完全同步，见「密码模式」 |
| **UCenter version is 1.7.0 or above** | 关闭 | 开启则直接按 1.7.0+ 处理；关闭时按需自动探测。影响手机号读取与改密写回格式，不影响密码校验算法 |
| **启用手机号同步** | 关闭 | 读取 UCenter 1.7.0+ 的 `secmobicc/secmobile` 写入 `phoneNumber`。不覆盖用户自行修改或解绑的号码，详见 [手机号同步说明](docs/phone-sync.md) |
| **信任 UCenter 手机号** | 关闭 | 需同时开启「启用手机号同步」且为 UCenter 1.7.0+。开启后直接将唯一归属的 UCenter 号码标为已验证，支持未迁移用户短信直登。**仅在 Discuz 侧绑定手机号必须经过短信验证时开启** |
| **标记手机号已验证** | 关闭 | 未开启「信任 UCenter 手机号」时，仅在 UCenter 密码登录成功后将一致且唯一归属的号码标为已验证；不支持未迁移用户短信直登。**同样要求 Discuz 侧手机号经过短信验证** |
| **标记邮箱已验证** | 开启 | 将迁移邮箱标为已验证；如需用户在 Keycloak 重新验证请关闭 |

## 部署安全

### 1. 保护插件维护的用户属性

插件维护四个属性：`ucenter-uid`、`ucenter-phone`、`ucenter-phone-checked`、`phoneNumberVerified`。如果允许用户自行修改，完全同步模式下篡改 `ucenter-uid` 可将密码写回任意 UCenter 账户，篡改其余属性则会绕过手机号同步和复核规则。

请确保两项配置到位：

1. **不要**在 User Profile 中将这四个属性设为可编辑。
2. 在启动参数或 `conf/keycloak.conf` 中配置只读属性（适用于 Keycloak 26.8 `declarative-user-profile`）。这是必需项，不是兜底：

   ```text
   --spi-user-profile--declarative-user-profile--read-only-attributes=ucenter-*,phoneNumberVerified
   --spi-user-profile--declarative-user-profile--admin-read-only-attributes=ucenter-*
   ```

   - `ucenter-phone`、`ucenter-phone-checked` 没有在 User Profile 中声明。Realm 的 Unmanaged Attributes 设为 Enabled（`unmanagedAttributePolicy=ENABLED`）时，用户可以自行读写这类未声明属性；设为只允许管理员编辑（`ADMIN_EDIT`）时，管理员可以写。缺少这项配置，用户就可以给自己新增 `ucenter-phone-checked`，让升级前的已验证号码躲过复核。
   - 配好之后（在 Keycloak 26.8.2、Enabled 策略下验证）：用户修改或新增 `ucenter-*`、`phoneNumberVerified` 会被拒绝（400），管理员修改 `ucenter-*` 会被拒绝，管理员仍可修改 `phoneNumberVerified`；其他未登记的普通属性照常读写。
   - 使用 `ucenter-*` 通配符可覆盖插件当前及后续新增的 `ucenter-` 属性（在 shell 命令行中传入时注意加引号防止 `*` 被展开）；也可以显式逐个列出。
   - `phoneNumberVerified` 保留给管理员可编辑，方便处理并发导致的重复验证清理。
   - 插件本身与 `phone-provider` 直接写入用户属性，不受只读配置影响。
   - **可见性**：按上述配置后，管理台和 Admin REST 都看不到未声明的 `ucenter-phone`、`ucenter-phone-checked`，用户自己也看不到。这是 Keycloak 的行为：命中只读配置的未声明属性没有 User Profile 元数据，读取时被过滤掉；数据仍然保存着，不是插件丢了数据。已声明属性是否可见，由声明里的查看权限决定。如需让管理员查看，可在 User Profile 中声明这两个属性，查看权限只给 admin，编辑权限留空（不给任何人）：这样它们对所有人只读，管理员保存用户时即使请求里没带上，也会保留原值。

### 2. 限制管理权限

拥有 `manage-realm` 权限的管理员可以修改联邦组件的 JDBC URL，使 Keycloak 向任意主机和端口发起连接，请仅将该权限授予可信管理员。

### 3. 不要让同一个 uid 换人

插件按 `ucenter-uid` 认定本地账号属于哪个 UCenter 用户：校验 UCenter 密码、完全同步写回密码、复核手机号，以及 Discuz 改名后找回账号，都以它为准。以下两种情况会让同一个 uid 换成另一个人：

- **组件改连另一套 UCenter**：把 JDBC URL 或表前缀改成指向另一个站点或库，而组件本身不变（组件 ID 不变）。改连之前必须先删除该组件导入的本地用户，或者改为新建一个组件。
- **UCenter 的 members 表是 MySQL 8.0 以下的 InnoDB 表**：8.0 以下的 InnoDB 不持久化自增计数器，重启后按现有最大 uid 加 1 重算。删除 uid 最大的已迁移用户后，如果在下一个用户注册前重启，这个 uid 就会分给新注册的人。不要这样删除已迁移用户；必须删除时，同时在 Keycloak 删除对应的本地账号。手动调高 `AUTO_INCREMENT` 也可以，但 8.0 以下重启会撤销这个设置，只管到下次重启。

后果：新库里或新注册的、持有同一 uid 的人，用自己的用户名、邮箱或手机号查找时，会被找回到旧账号。旧账号还没有本地密码，或者开着完全同步时，他用自己的 UCenter 密码就能登录这个旧账号；开着「信任 UCenter 手机号」时，短信也能登录。

## 升级要点

从旧版本（如 1.8.0 及更早版本）升级前，请先核对以下事项，完整说明与滚动升级步骤见 [旧版本升级指南](docs/upgrade.md)：

- **不要新旧版本混跑**：滚动升级或蓝绿切换时，先关闭「启用手机号同步」，待所有节点完成升级后再重新开启。
- **核对现有 JDBC 配置**：确认 URL 和表前缀符合新的白名单规则（例如将 URL 中的 `user`/`password` 移至管理台表单），否则运行时组件会停止查询 UCenter。
- **规范化手机号数据**：按手机号查找已移除全表扫描兜底，不规范的 `secmobicc/secmobile` 会被视为无号码。
- **配置只读属性**：按「部署安全」将 `ucenter-*` 与 `phoneNumberVerified` 设为只读。

## 更多文档

- [手机号同步机制、复核与已知限制](docs/phone-sync.md)
- [从旧版本升级指南](docs/upgrade.md)
