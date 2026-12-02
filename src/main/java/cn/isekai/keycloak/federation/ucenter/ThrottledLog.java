package cn.isekai.keycloak.federation.ucenter;

import org.jboss.logging.Logger;

import java.sql.SQLException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;

/**
 * 限频且脱敏的日志
 * <p>
 * 每个时间窗内只有第一条按指定级别输出（可带堆栈），其余降为一行不带堆栈的 DEBUG，
 * 下一条放行的日志会报告期间降级了多少条。数据库故障或匿名请求洪泛时每个请求都会失败，
 * 逐条 WARN 仍会刷屏；降为 DEBUG 后需要时可临时打开，被降级的条数也不会丢。
 * <p>
 * 异常只输出类名、SQLState、错误码和去掉 {@code jdbc:} 开头片段后的消息：Agroal 的部分异常消息带完整 jdbcUrl，
 * 而 URL 里可能有口令。堆栈用脱敏后的副本输出，保留原始调用帧，原异常及其 cause 的消息都不会进日志。
 * 调用方传入的 message 视为可信常量，原样输出。
 */
final class ThrottledLog {
    private static final Pattern JDBC_FRAGMENT = Pattern.compile("(?i)jdbc:\\S*");
    private static final String JDBC_PLACEHOLDER = "<jdbc-url>";
    // cause 链最多展开的层数，防止异常互相引用时无限展开
    private static final int MAX_CAUSE_DEPTH = 8;
    private static final String FQCN = ThrottledLog.class.getName();

    private final Logger logger;
    private final long windowNanos;
    // 下一个时间窗的起点（System.nanoTime），初值为创建时刻，第一条日志总能放行
    private final AtomicLong nextWindowStart = new AtomicLong(System.nanoTime());
    private final AtomicLong suppressed = new AtomicLong();

    ThrottledLog(Logger logger, Duration window) {
        this.logger = logger;
        this.windowNanos = window.toNanos();
    }

    /**
     * 输出一条限频日志
     *
     * @param level   放行时使用的级别
     * @param message 可信的日志正文（不做脱敏）
     * @param error   关联的异常，可为 null；放行时附带脱敏后的堆栈
     */
    void log(Logger.Level level, String message, Throwable error) {
        String text = error == null ? message : message + ": " + describe(error);
        if (tryAcquire()) {
            long skipped = suppressed.getAndSet(0);
            String full = skipped == 0 ? text
                    : text + " (" + skipped + " similar messages were logged at DEBUG since the last one)";
            // 传本类名作 FQCN，日志里的调用位置显示为实际调用方而不是这里
            logger.log(level, FQCN, full, error == null ? null : sanitizedCopy(error));
        } else {
            suppressed.incrementAndGet();
            logger.debug(FQCN, text, null);
        }
    }

    /**
     * 无锁抢占当前时间窗：同一窗口内只有一个线程能成功
     *
     * @return 是否放行
     */
    private boolean tryAcquire() {
        long now = System.nanoTime();
        long start = nextWindowStart.get();
        return now - start >= 0 && nextWindowStart.compareAndSet(start, now + windowNanos);
    }

    /**
     * 单行描述异常：类名、SQLState、错误码与脱敏后的消息
     *
     * @param error 异常
     * @return 不含 jdbc URL 的单行描述
     */
    static String describe(Throwable error) {
        StringBuilder sb = new StringBuilder(error.getClass().getName());
        if (error instanceof SQLException sql) {
            sb.append(" [SQLState=").append(sql.getSQLState())
                    .append(", errorCode=").append(sql.getErrorCode()).append(']');
        }
        String message = stripJdbcUrls(error.getMessage());
        if (message != null && !message.isEmpty()) {
            sb.append(": ").append(message);
        }
        return sb.toString();
    }

    /**
     * 把文本里 {@code jdbc:} 开头的片段（到下一个空白为止）替换为占位符
     *
     * @param text 原文，可为 null
     * @return 脱敏后的文本
     */
    static String stripJdbcUrls(String text) {
        return text == null ? null : JDBC_FRAGMENT.matcher(text).replaceAll(JDBC_PLACEHOLDER);
    }

    /**
     * 复制异常链：每一层换成脱敏后的描述，保留原堆栈帧
     *
     * @param error 原异常
     * @return 可安全输出堆栈的副本
     */
    static Throwable sanitizedCopy(Throwable error) {
        List<Throwable> chain = new ArrayList<>();
        Set<Throwable> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        for (Throwable t = error; t != null && chain.size() < MAX_CAUSE_DEPTH && seen.add(t); t = t.getCause()) {
            chain.add(t);
        }
        Throwable copy = null;
        for (int i = chain.size() - 1; i >= 0; i--) {
            copy = new SanitizedException(describe(chain.get(i)), copy, chain.get(i).getStackTrace());
        }
        return copy;
    }

    /** 只承载脱敏描述与原堆栈帧，toString 直接给出描述（其中已含原异常类名）。 */
    private static final class SanitizedException extends Exception {
        private static final long serialVersionUID = 1L;

        SanitizedException(String description, Throwable cause, StackTraceElement[] stackTrace) {
            super(description, cause, false, true);
            setStackTrace(stackTrace);
        }

        @Override
        public String toString() {
            return getMessage();
        }
    }
}
