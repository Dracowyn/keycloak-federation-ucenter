package cn.isekai.keycloak.federation.ucenter;

import org.jboss.logging.Logger;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.cache.UserCache;
import org.keycloak.models.utils.UserModelDelegate;
import org.keycloak.storage.ReadOnlyException;
import org.keycloak.storage.UserStoragePrivateUtil;

import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;

/**
 * UCenter 手机号同步规则，所有写入 phoneNumber / phoneNumberVerified 的路径都必须经过这里，重复调用结果不变。
 * <p>
 * 输入的本地用户必须已核对过联邦链接与 ucenter-uid。{@link #UCENTER_PHONE_ATTR} 标记记录插件最后写入或认领的
 * UCenter 号码：本地号码等于标记，说明号码由插件管理、用户没在 Keycloak 动过它。
 * <ol>
 *     <li>没有读 UCenter 号码（未开启手机号同步或 UCenter 低于 1.7.0）：不做任何改动。</li>
 *     <li>号码由插件管理而 UCenter 号码变了：跟随上游。换成新号码时去掉旧号码的验证状态；
 *     UCenter 没有号码时删除本地号码、验证状态与标记。</li>
 *     <li>本地无号码且有标记（用户在 Keycloak 解绑过），或本地号码与标记、UCenter 都不同（用户改过）：维持现状。</li>
 *     <li>本地无号码且无标记：写入号码并记录标记（首次认领）；本地号码与 UCenter 一致而标记不同或缺失：补记标记（认领）。</li>
 * </ol>
 * 插件写入号码时不写 phoneNumberVerified="false"，未验证就让该属性缺失；
 * 因此号码由插件管理且该属性显式为 "false"，表示外部（phone-provider 或管理员）撤销过验证，插件不会再改回 "true"。
 * <p>
 * 导入用户校验（{@link #recheck}）复核已验证的号码：由插件管理的跟随上游；没有标记、且插件还没看过的（升级前验证的）
 * 与 UCenter 一致且 UCenter 只把它给了本人就认领，否则撤销。撤销时标记写成 {@link #RELEASED_MARKER}，
 * 它不可能等于任何号码，之后本地号码算用户自己的选择，用户重新做短信验证后不会再被复核撤销。
 * {@link #PHONE_CHECKED_ATTR} 记录这一版本的插件已经看过该用户：之后在 Keycloak 里做的短信验证没有标记，
 * 但不是升级前的数据，不复核。
 */
public final class PhoneNumberSync {
    private static final Logger logger = Logger.getLogger(PhoneNumberSync.class);
    // 「不标记」类 WARN 可由匿名的按号码查找反复触发，按 60 秒窗口限频；撤销类 WARN 只在真正写入时出现，不限频
    private static final Duration LOG_THROTTLE_WINDOW = Duration.ofSeconds(60);
    private static final ThrottledLog NOT_SOLE_OWNER_LOG = new ThrottledLog(logger, LOG_THROTTLE_WINDOW);
    private static final ThrottledLog ALREADY_VERIFIED_LOG = new ThrottledLog(logger, LOG_THROTTLE_WINDOW);
    private static final ThrottledLog EVICTION_FAILURE_LOG = new ThrottledLog(logger, LOG_THROTTLE_WINDOW);

    public static final String PHONE_NUMBER_ATTR = "phoneNumber";
    public static final String PHONE_VERIFIED_ATTR = "phoneNumberVerified";
    /**
     * 插件最后一次写入或认领的 UCenter 号码。
     */
    public static final String UCENTER_PHONE_ATTR = "ucenter-phone";
    /**
     * 复核撤销验证后写入的标记：插件不再管理这个号码。不是合法号码，不会等于本地号码。
     */
    public static final String RELEASED_MARKER = "released";
    /**
     * 这一版本的插件已经看过该用户的验证状态（即时迁移、导入用户校验或同步处理过）。
     * 之后出现的「没有标记 + 已验证」来自用户在 Keycloak 里做的短信验证，不按升级前的数据复核。
     */
    public static final String PHONE_CHECKED_ATTR = "ucenter-phone-checked";

    private static final String UCENTER_UID_ATTR = "ucenter-uid";
    private static final String TRUE = "true";
    private static final String FALSE = "false";

    /**
     * UCenter 行里的号码。
     *
     * @param read   是否读过号码；未开启手机号同步或 UCenter 低于 1.7.0 时为 false，同步规则不做任何改动
     * @param number 规范化后的号码；read 为 true 时 null 表示 UCenter 没有号码或号码不规范
     */
    public record UpstreamPhone(boolean read, String number) {
        public static final UpstreamPhone NOT_READ = new UpstreamPhone(false, null);

        public static UpstreamPhone of(String number) {
            return new UpstreamPhone(true, number == null || number.isEmpty() ? null : number);
        }
    }

    /**
     * 在 UCenter 中按号码精确查询归属的结果。
     *
     * @param completed 查询是否完成；拿不到连接、查询失败或无法确定 UCenter 版本时为 false
     * @param uid       唯一持有该号码的 uid；查询完成时 null 表示没有持有人、有多个持有人或号码不规范
     */
    public record PhoneOwnership(boolean completed, String uid) {
        public static final PhoneOwnership UNKNOWN = new PhoneOwnership(false, null);

        /**
         * @param uid 唯一持有人；没有或有多个持有人时传 null
         */
        public static PhoneOwnership of(String uid) {
            return new PhoneOwnership(true, uid);
        }

        /**
         * @return 查询完成，且号码在 UCenter 只属于 expectedUid
         */
        public boolean isSoleOwner(String expectedUid) {
            return completed && uid != null && uid.equals(expectedUid);
        }
    }

    /**
     * 在 UCenter 中按号码精确查询归属。
     */
    @FunctionalInterface
    public interface UCenterPhoneOwner {
        /**
         * @param phoneNumber "+区号 号码"
         * @return 归属查询结果，查询失败时 {@link PhoneOwnership#completed()} 为 false
         */
        PhoneOwnership uniqueOwnerUid(String phoneNumber);
    }

    /**
     * 在本地库按号码查用户；包级可见，便于测试替换。
     */
    @FunctionalInterface
    interface LocalPhoneSearch {
        Stream<UserModel> search(RealmModel realm, String phoneNumber);
    }

    /**
     * 在本地库按 ID 取用户，绕过用户缓存与导入用户校验；包级可见，便于测试替换。
     */
    @FunctionalInterface
    interface LocalUserLookup {
        UserModel getUserById(RealmModel realm, String id);
    }

    /**
     * 让 Keycloak 用户缓存中该用户失效；包级可见，便于测试替换。
     */
    @FunctionalInterface
    interface UserCacheEviction {
        void evict(RealmModel realm, UserModel user);
    }

    // 「信任 UCenter 手机号」是否生效：须同时开启手机号同步
    private final boolean trusted;
    // 「标记手机号已验证」：UCenter 密码校验成功后才标记
    private final boolean verifyAfterPassword;
    private final String providerId;
    private final UCenterPhoneOwner ucenterOwner;
    private final LocalPhoneSearch localSearch;
    private final LocalUserLookup localUsers;
    private final UserCacheEviction cacheEviction;

    /**
     * @param session      KeycloakSession
     * @param config       组件配置
     * @param providerId   本联邦组件 ID，用于识别由本插件联邦的用户
     * @param ucenterOwner 标记已验证、认领升级前的验证前确认号码在 UCenter 只属于本用户
     */
    public PhoneNumberSync(KeycloakSession session, UCenterConfig config, String providerId,
                           UCenterPhoneOwner ucenterOwner) {
        // 只查本地库：走 session.users() 会递归回本插件并再次查询 UCenter
        this(config, providerId, ucenterOwner, (realm, phoneNumber) -> UserStoragePrivateUtil.userLocalStorage(session)
                        .searchForUserByUserAttributeStream(realm, PHONE_NUMBER_ATTR, phoneNumber),
                (realm, id) -> UserStoragePrivateUtil.userLocalStorage(session).getUserById(realm, id),
                (realm, user) -> {
                    // 本地库适配器直接写属性不会登记缓存失效，缓存中的旧副本会一直被返回
                    UserCache userCache = session.getProvider(UserCache.class);
                    if (userCache != null) {
                        userCache.evict(realm, user);
                    }
                });
    }

    PhoneNumberSync(UCenterConfig config, String providerId, UCenterPhoneOwner ucenterOwner,
                    LocalPhoneSearch localSearch, LocalUserLookup localUsers, UserCacheEviction cacheEviction) {
        this.trusted = config.getPhoneNumberEnabled() && config.getPhoneNumberTrusted();
        this.verifyAfterPassword = config.getPhoneNumberVerified();
        this.providerId = providerId;
        this.ucenterOwner = ucenterOwner;
        this.localSearch = localSearch;
        this.localUsers = localUsers;
        this.cacheEviction = cacheEviction;
    }

    /**
     * 按规则同步本地用户的手机号；确有属性写入时让 Keycloak 用户缓存中该用户失效。
     * <p>
     * 只在 phoneNumberVerified 属性缺失时才可能标记已验证（显式 "false" 是外部撤销，不改回）；
     * 标记前确认号码在 UCenter 只属于本用户，且没有其他本地账户已验证同一号码。
     * <p>
     * 规则按本地库里的真实用户判断和写入：传进来的可能是缓存层的 UserAdapter，它读属性时又可能转给
     * {@link #hideVerification} 返回的视图，读到的验证状态不真实。取不到真实用户就什么都不改。
     * <p>
     * 已知限制：本地已有相同号码但未验证的用户，第一次按号码查找时，Keycloak 先查本地库，
     * 该用户随本地库结果进入 phone-provider 的过滤，插件随后才把他标为已验证，
     * 因此这一次仍判为未验证，下一次查找才正常。
     *
     * @param realm          RealmModel
     * @param user           联邦链接与 ucenter-uid 均已核对的本地用户，或包着它的视图
     * @param upstream       UCenter 行里的号码
     * @param passwordProven 本次是否刚成功校验过 UCenter 密码
     * @return true 表示同步后本地号码与 UCenter 号码一致（匹配），false 表示不匹配
     */
    public boolean sync(RealmModel realm, UserModel user, UpstreamPhone upstream, boolean passwordProven) {
        if (!upstream.read()) {
            return false;
        }
        UserModel actual = localUsers.getUserById(realm, user.getId());
        if (actual == null) {
            return false;
        }
        if (awaitsUnmarkedRecheck(actual)) {
            // 升级前验证、还没复核的号码留给导入用户校验（认领前要核对唯一归属），这里不认领，也不记「已看过」
            return actual.getFirstAttribute(PHONE_NUMBER_ATTR).equals(upstream.number());
        }
        boolean matched = apply(realm, actual, upstream, trusted || (passwordProven && verifyAfterPassword));
        markChecked(actual);
        return matched;
    }

    /**
     * 导入用户校验是否需要回读 UCenter：本地号码已验证，且由插件管理（本地号码 == 标记），
     * 或属于 {@link #awaitsUnmarkedRecheck} 的升级前数据。
     * 没有标记但未验证、标记与本地号码不同（用户改过或已撤销过）、插件看过之后才验证的都不复核。
     *
     * @param user 本组件联邦的本地用户
     * @return 是否需要复核
     */
    static boolean needsRecheck(UserModel user) {
        String localPhone = user.getFirstAttribute(PHONE_NUMBER_ATTR);
        if (localPhone == null || !isVerified(user)) {
            return false;
        }
        return localPhone.equals(user.getFirstAttribute(UCENTER_PHONE_ATTR)) || awaitsUnmarkedRecheck(user);
    }

    /**
     * 「没有标记 + 已验证」且插件还没看过该用户：升级前由旧版本插件或 phone-provider 写入的 "true"，须复核一次。
     *
     * @param user 本组件联邦的本地用户
     * @return 是否待做升级前数据的复核
     */
    static boolean awaitsUnmarkedRecheck(UserModel user) {
        return user.getFirstAttribute(PHONE_NUMBER_ATTR) != null && isVerified(user)
                && user.getFirstAttribute(UCENTER_PHONE_ATTR) == null
                && user.getFirstAttribute(PHONE_CHECKED_ATTR) == null;
    }

    /**
     * 记下「这一版本的插件已看过该用户」，已有时不写。
     * <p>
     * 不让用户缓存失效：这个属性只在导入用户校验与 {@link #sync} 里读，两处读的都是本地库加载的用户，
     * 不经过用户缓存，缓存里的副本缺这个属性不影响判断。
     *
     * @param user 本地库中的用户（不是隐藏视图）
     */
    public static void markChecked(UserModel user) {
        if (user.getFirstAttribute(PHONE_CHECKED_ATTR) == null) {
            user.setSingleAttribute(PHONE_CHECKED_ATTR, TRUE);
        }
    }

    /**
     * 导入用户校验（{@code ImportedUserValidation}）用：按 ucenter-uid 读到 UCenter 行后复核已验证的号码，
     * 调用前须满足 {@link #needsRecheck}，且 upstream 已读过号码。复核完成后记下「已看过」。
     * <ul>
     *     <li>由插件管理的号码：按与 {@link #sync} 相同的规则跟随上游，但从不标记已验证。
     *     校验发生在按旧号码搜索的结果流里，phone-provider 拿到结果后不再核对号码，只看 phoneNumberVerified：
     *     若此时把新号码标为已验证，该用户会以已验证身份出现在旧号码的搜索结果里，被选为旧号码的账户。
     *     新号码留待按新号码查找或密码登录时按信任规则标记。</li>
     *     <li>没有标记的号码（升级前由旧版本插件或 phone-provider 写入的 "true"）：与 UCenter 一致、
     *     且 UCenter 只把这个号码给了本人才认领，保留已验证；不一致、UCenter 没有号码、一号多人或持有人不是本人就撤销。
     *     旧版本的「已验证」来自更弱的规则（按号码查找不判断一号多人，密码登录后标记不查唯一持有人），所以要核对归属。</li>
     * </ul>
     *
     * @param realm    RealmModel
     * @param user     联邦链接与 ucenter-uid 均已核对的本地用户
     * @param upstream 按 ucenter-uid 读到的 UCenter 号码
     * @return 复核是否完成；false 表示归属查询失败，什么都没写，调用方按「复核没能完成」处理
     */
    boolean recheck(RealmModel realm, UserModel user, UpstreamPhone upstream) {
        String localPhone = user.getFirstAttribute(PHONE_NUMBER_ATTR);
        if (user.getFirstAttribute(UCENTER_PHONE_ATTR) != null) {
            apply(realm, user, upstream, false);
            markChecked(user);
            return true;
        }
        if (!localPhone.equals(upstream.number())) {
            revokeVerification(realm, user, upstream.number() == null
                    ? "UCenter has no phone number for this user" : "UCenter holds a different phone number");
            return true;
        }
        PhoneOwnership ownership = ucenterOwner.uniqueOwnerUid(localPhone);
        if (!ownership.completed()) {
            return false;
        }
        if (!ownership.isSoleOwner(user.getFirstAttribute(UCENTER_UID_ATTR))) {
            revokeVerification(realm, user, "UCenter does not give this phone number to this user alone");
            return true;
        }
        user.setSingleAttribute(UCENTER_PHONE_ATTR, localPhone);
        markChecked(user);
        cacheEviction.evict(realm, user);
        logger.infof("Verified phone number of user %s matches UCenter, claimed it", user.getId());
        return true;
    }

    /**
     * 复核不通过（UCenter 行已不存在、ucenter-uid 已损坏、或没有标记的已验证号码与 UCenter 不一致或不只属于本人）：
     * 写 phoneNumberVerified="false"（显式撤销，不会被改回），标记写成 {@link #RELEASED_MARKER}，之后不再复核这个号码。
     *
     * @param realm  RealmModel
     * @param user   联邦链接已核对的本地用户
     * @param reason 可信的英文原因，写进 WARN
     */
    void revokeVerification(RealmModel realm, UserModel user, String reason) {
        String localPhone = user.getFirstAttribute(PHONE_NUMBER_ATTR);
        user.setSingleAttribute(PHONE_VERIFIED_ATTR, FALSE);
        user.setSingleAttribute(UCENTER_PHONE_ATTR, RELEASED_MARKER);
        markChecked(user);
        cacheEviction.evict(realm, user);
        logger.warnf("%s, revoked verification of phone number %s for user %s",
                reason, UCenterFederationProvider.maskPhoneNumber(localPhone), user.getId());
    }

    /**
     * 需要复核却没能完成时（读不到 UCenter、版本探测失败、熔断期内）：不写任何属性，
     * 返回只在当前请求有效、隐藏 phoneNumberVerified 的视图，phone-provider 因而按未验证处理。
     * 先让用户缓存中该用户失效：Keycloak 按号码搜索时，已登记失效的用户才会返回这个视图，否则返回缓存里的旧副本。
     *
     * @param realm RealmModel
     * @param user  本地用户
     * @return 隐藏验证状态的视图
     */
    UserModel hideVerification(RealmModel realm, UserModel user) {
        try {
            cacheEviction.evict(realm, user);
        } catch (RuntimeException e) {
            // 没有活动事务时用户缓存拒绝驱逐；视图照样返回，只是按号码搜索可能拿到缓存里的旧副本
            EVICTION_FAILURE_LOG.log(Logger.Level.WARN, "Cannot evict user " + user.getId() + " from the user cache", e);
        }
        return new VerificationHiddenUser(user);
    }

    private boolean apply(RealmModel realm, UserModel user, UpstreamPhone upstream, boolean shouldVerify) {
        if (!upstream.read()) {
            return false;
        }
        String ucenterPhone = upstream.number();
        String localPhone = user.getFirstAttribute(PHONE_NUMBER_ATTR);
        String marker = user.getFirstAttribute(UCENTER_PHONE_ATTR);
        boolean managed = localPhone != null && localPhone.equals(marker);
        if (ucenterPhone == null) {
            if (managed) {
                clearManagedPhone(realm, user);
            }
            return false;
        }
        boolean changed;
        if (localPhone == null) {
            if (marker != null) {
                // 用户在 Keycloak 解绑过号码，不回填
                return false;
            }
            changed = assignPhone(user, ucenterPhone);
        } else if (localPhone.equals(ucenterPhone)) {
            changed = claimPhone(user, ucenterPhone, marker);
        } else if (managed) {
            logger.infof("UCenter phone number of user %s changed, following upstream", user.getId());
            changed = assignPhone(user, ucenterPhone);
        } else {
            // 用户在 Keycloak 改过号码，用户的选择优先
            return false;
        }
        if (shouldVerify && user.getFirstAttribute(PHONE_VERIFIED_ATTR) == null) {
            changed |= markVerifiedIfOwned(realm, user, ucenterPhone);
        }
        if (changed) {
            cacheEviction.evict(realm, user);
        }
        return true;
    }

    /**
     * 信任开启时，UCenter 表明号码只属于 ownerUid：撤销其他由本插件联邦、号码由插件管理且已验证的用户，
     * 写 phoneNumberVerified="false"。信任未开启时 UCenter 号码不可信，不据此改动别人的账户。
     *
     * @param realm       RealmModel
     * @param phoneNumber "+区号 号码"
     * @param ownerUid    UCenter 中唯一持有该号码的 uid
     */
    public void revokeStaleHolders(RealmModel realm, String phoneNumber, String ownerUid) {
        if (!trusted) {
            return;
        }
        List<UserModel> stale;
        try (Stream<UserModel> candidates = localSearch.search(realm, phoneNumber)) {
            stale = candidates
                    .filter(candidate -> providerId.equals(candidate.getFederationLink()))
                    .filter(candidate -> !ownerUid.equals(candidate.getFirstAttribute(UCENTER_UID_ATTR)))
                    .filter(candidate -> phoneNumber.equals(candidate.getFirstAttribute(PHONE_NUMBER_ATTR)))
                    .filter(candidate -> phoneNumber.equals(candidate.getFirstAttribute(UCENTER_PHONE_ATTR)))
                    .filter(PhoneNumberSync::isVerified)
                    .toList();
        }
        for (UserModel holder : stale) {
            holder.setSingleAttribute(PHONE_VERIFIED_ATTR, FALSE);
            cacheEviction.evict(realm, holder);
            logger.warnf("Phone number %s now belongs to UCenter uid %s, revoked verification of user %s",
                    UCenterFederationProvider.maskPhoneNumber(phoneNumber), ownerUid, holder.getId());
        }
    }

    /**
     * 写入新号码：记录标记，去掉验证状态（旧号码的验证不能沿用到新号码，未验证就让属性缺失）。
     * 无条件删除，不先读再判断：读到的验证状态可能来自隐藏视图。
     */
    private static boolean assignPhone(UserModel user, String phoneNumber) {
        user.setSingleAttribute(PHONE_NUMBER_ATTR, phoneNumber);
        user.setSingleAttribute(UCENTER_PHONE_ATTR, phoneNumber);
        user.removeAttribute(PHONE_VERIFIED_ATTR);
        return true;
    }

    /**
     * 本地号码与 UCenter 一致时认领为插件管理的号码。
     * 没有标记的是旧版本数据：旧版本即时迁移给所有用户写过 "false"，首次认领时清掉，按首次认领处理。
     * 已有其他标记时（用户改成了与 UCenter 相同的号码）只更新标记，显式 "false" 仍视为撤销。
     */
    private static boolean claimPhone(UserModel user, String phoneNumber, String marker) {
        if (phoneNumber.equals(marker)) {
            return false;
        }
        user.setSingleAttribute(UCENTER_PHONE_ATTR, phoneNumber);
        if (marker == null && user.getFirstAttribute(PHONE_VERIFIED_ATTR) != null && !isVerified(user)) {
            user.removeAttribute(PHONE_VERIFIED_ATTR);
        }
        return true;
    }

    /**
     * UCenter 删除了由插件管理的号码：删除本地号码、验证状态与标记，之后 UCenter 再出现号码按首次认领处理。
     */
    private void clearManagedPhone(RealmModel realm, UserModel user) {
        user.removeAttribute(PHONE_NUMBER_ATTR);
        user.removeAttribute(PHONE_VERIFIED_ATTR);
        user.removeAttribute(UCENTER_PHONE_ATTR);
        cacheEviction.evict(realm, user);
        logger.infof("UCenter phone number of user %s was removed upstream, cleared local phone number", user.getId());
    }

    /**
     * 号码在 UCenter 只属于本用户、且没有其他本地账户已验证同一号码时标记为已验证。
     * phone-provider 只接受唯一一个已验证账户，重复标记会让该号码的短信登录全部失效。
     *
     * @return 是否写入了已验证标记
     */
    private boolean markVerifiedIfOwned(RealmModel realm, UserModel user, String phoneNumber) {
        String uid = user.getFirstAttribute(UCENTER_UID_ATTR);
        // 查询失败按「不确定」处理，不标记
        if (uid == null || !ucenterOwner.uniqueOwnerUid(phoneNumber).isSoleOwner(uid)) {
            NOT_SOLE_OWNER_LOG.log(Logger.Level.WARN, "Phone number " + UCenterFederationProvider.maskPhoneNumber(phoneNumber)
                    + " is not held by UCenter uid " + uid + " alone, not marking user " + user.getId() + " as verified", null);
            return false;
        }
        Optional<UserModel> owner = findOtherVerifiedOwner(realm, user, phoneNumber);
        if (owner.isPresent()) {
            ALREADY_VERIFIED_LOG.log(Logger.Level.WARN, "Phone number " + UCenterFederationProvider.maskPhoneNumber(phoneNumber)
                    + " is already verified by local user " + owner.get().getId() + ", not marking user " + user.getId()
                    + " as verified", null);
            return false;
        }
        user.setSingleAttribute(PHONE_VERIFIED_ATTR, TRUE);
        return true;
    }

    private Optional<UserModel> findOtherVerifiedOwner(RealmModel realm, UserModel user, String phoneNumber) {
        String selfId = user.getId();
        try (Stream<UserModel> candidates = localSearch.search(realm, phoneNumber)) {
            return candidates
                    .filter(candidate -> !candidate.getId().equals(selfId))
                    .filter(PhoneNumberSync::isVerified)
                    .findFirst();
        }
    }

    static boolean isVerified(UserModel user) {
        return user.getAttributeStream(PHONE_VERIFIED_ATTR).anyMatch(TRUE::equals);
    }

    /**
     * 对外隐藏 phoneNumberVerified 的用户视图，只由 {@link #hideVerification} 在当前请求里返回，插件自己从不经由它写入。
     * 本请求经由这个视图写过 "true"（例如本人刚完成短信验证）或删除过该属性后就不再隐藏，读到的是刚写入的值。
     * 隐藏期间写入 "true" 时同时对内部用户记下「已看过」（{@link #markChecked}）：这是插件看过之后的验证，
     * 不能在 UCenter 恢复后被当成升级前的数据复核撤销。
     * <p>
     * 隐藏期间拒绝经由这个视图把该属性写成 "true" 以外的值（抛 {@link ReadOnlyException}）：phone-provider 给别的账户
     * 验证同一号码时，会对搜索到的同号码账户写 "false"，而它们看到的正是这个视图，这一写会永久撤销真实的已验证状态。
     * 抛出后，直接授权（按号码自动开户）、必需动作、REST 接口的请求整体回滚，新建的账户一并撤销；
     * 浏览器里的流程（注册表单、浏览器登录里的按号码自动开户）把异常转成错误页且不回滚，新账户留下、但拿不到 "true"，
     * 原账户的验证保持不变。
     */
    private static final class VerificationHiddenUser extends UserModelDelegate {
        private boolean hidden = true;

        VerificationHiddenUser(UserModel delegate) {
            super(delegate);
        }

        private boolean hides(String name) {
            return hidden && PHONE_VERIFIED_ATTR.equals(name);
        }

        @Override
        public String getFirstAttribute(String name) {
            return hides(name) ? null : super.getFirstAttribute(name);
        }

        @Override
        public Stream<String> getAttributeStream(String name) {
            return hides(name) ? Stream.empty() : super.getAttributeStream(name);
        }

        @Override
        public Map<String, List<String>> getAttributes() {
            Map<String, List<String>> attributes = super.getAttributes();
            if (!hidden || !attributes.containsKey(PHONE_VERIFIED_ATTR)) {
                return attributes;
            }
            Map<String, List<String>> visible = new HashMap<>(attributes);
            visible.remove(PHONE_VERIFIED_ATTR);
            return visible;
        }

        @Override
        public void setSingleAttribute(String name, String value) {
            List<String> values = value == null ? List.of() : List.of(value);
            refuseRevocationWhileHidden(name, values);
            boolean verifying = verifiesWhileHidden(name, values);
            super.setSingleAttribute(name, value);
            afterWrite(name, verifying);
        }

        @Override
        public void setAttribute(String name, List<String> values) {
            List<String> written = values == null ? List.of() : values;
            refuseRevocationWhileHidden(name, written);
            boolean verifying = verifiesWhileHidden(name, written);
            super.setAttribute(name, values);
            afterWrite(name, verifying);
        }

        @Override
        public void removeAttribute(String name) {
            super.removeAttribute(name);
            afterWrite(name, false);
        }

        private void refuseRevocationWhileHidden(String name, List<String> values) {
            if (hides(name) && values.stream().anyMatch(value -> !TRUE.equals(value))) {
                throw new ReadOnlyException("Phone verification of user " + getId()
                        + " cannot be revoked while its UCenter re-check is pending");
            }
        }

        /** 隐藏期间把验证状态写成 "true"：用户在复核没能完成时（重新）做了短信验证。 */
        private boolean verifiesWhileHidden(String name, List<String> values) {
            return hides(name) && !values.isEmpty() && values.stream().allMatch(TRUE::equals);
        }

        private void afterWrite(String name, boolean verifying) {
            if (verifying) {
                // 这次验证发生在插件看过该用户之后，记下「已看过」，否则真实状态仍是升级前的数据，恢复后会被复核撤销。
                // 写在内部的本地用户上，不经过这个视图
                markChecked(getDelegate());
            }
            if (PHONE_VERIFIED_ATTR.equals(name)) {
                hidden = false;
            }
        }
    }
}
