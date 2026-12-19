//! 内核日志级别宏 + 级别过滤 + 环形日志缓冲。
//!
//! 组成：
//! - 级别宏 `debug!`/`info!`/`warn!`/`error!`：统一经 [`__log`] 处理，
//!   调用点零改动即可获得级别过滤与崩溃回读能力；
//! - [`set_level`] 全局级别开关：低于当前级别的消息不输出（仍记录进环形缓冲）；
//! - 环形日志缓冲：`IrqSpinLock<RingBuffer>` 保存最后 N 条日志（所有级别），
//!   [`dump_crash_log`] 可回读（panic 时打印崩溃现场）。
//!
//! 级别划分：
//! - [`debug!`]：细节/调试信息（测试输出、寄存器状态等）
//! - [`info!`]：正常流程的关键节点（boot 进度、资源初始化完成等）
//! - [`warn!`]：可恢复的异常（降级、重试、资源不足但已处理）
//! - [`error!`]：错误（功能不可用、路径失败、硬件异常 dump 等）

use core::fmt;
use core::sync::atomic::{AtomicU8, Ordering};

use crate::collections::ring::RingBuffer;
use crate::sync::irq::IrqSpinLock;

/// 日志级别（数字越小越紧急；`Off` 关闭全部输出）。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum LogLevel {
    /// 关闭所有日志输出（环形缓冲仍记录）。
    Off = 0,
    /// 错误。
    Error = 1,
    /// 可恢复的异常。
    Warn = 2,
    /// 正常流程的关键节点（默认级别）。
    Info = 3,
    /// 细节/调试信息。
    Debug = 4,
}

impl LogLevel {
    /// 展示名（`level!` 前缀用）。
    pub const fn as_str(self) -> &'static str {
        match self {
            LogLevel::Off => "OFF",
            LogLevel::Error => "ERR",
            LogLevel::Warn => "WRN",
            LogLevel::Info => "INF",
            LogLevel::Debug => "DBG",
        }
    }
}

/// 当前全局输出级别（默认 `Info`）。
static LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Info as u8);

/// 设置全局输出级别：低于该级别的日志不输出（仍进入环形缓冲）。
pub fn set_level(l: LogLevel) {
    LEVEL.store(l as u8, Ordering::Relaxed);
}

/// 当前全局输出级别。
pub fn level() -> LogLevel {
    let v = LEVEL.load(Ordering::Relaxed);
    if v <= LogLevel::Debug as u8 {
        // SAFETY: 只有合法级别会被存储（[`set_level`] 的输入受 enum 约束）。
        unsafe { core::mem::transmute::<u8, LogLevel>(v) }
    } else {
        LogLevel::Info
    }
}

/// `l` 是否达到输出阈值。
#[inline]
fn enabled(l: LogLevel) -> bool {
    l <= level()
}

/// 环形日志缓冲行数（崩溃回读最后 N 条）。
pub const RING_LINES: usize = 64;
/// 每条日志最大字节数（超长**显式截断**：追加 `...[truncated]` 标记，
/// 经 [`crate::console::truncation_count`] 可观测——KM3：静默截断即伪交付）。
///
/// 默认值理由（S17）：512 B 为审查实测下游需求所定——mm/pci/vfs_init 的
/// 遥测 JSON 行、ata_pio 寄存器 dump 行普遍接近或超过旧值 256；环形缓冲
/// 静态代价 64×512B=32KiB `.bss`，对自检环境（-m 128M）与真实平台均可忽略。
pub const LINE_CAP: usize = 512;

/// 环形日志缓冲：中断安全锁保护（多核 + 中断上下文安全）。
/// 行以 `[u8; LINE_CAP]` 存储，`\0` 结尾（多余部分为零填充）。
static LOG_RING: IrqSpinLock<RingBuffer<[u8; LINE_CAP], RING_LINES>> =
    IrqSpinLock::new(RingBuffer::new());

/// 最近一次日志的**调用点返回地址**（诊断用；0 = 还没有日志）。
///
/// 为什么需要：有些日志发生在**很深**的调用链里，而「日志 + 控制台 + 终端逐字符绘制」是一整棵
/// 子树，会直接抬高峰值栈深。要按「延后输出」的技法把它挪走，先得知道**是哪一条**——而符号
/// 反解在内联下会把调用者归到别的函数上（实测：把日志的调用者归到 `fpu_template_snapshot`，
/// 而那个函数根本不打日志）。直接记调用点返回地址，看门狗刷新高水位时打出来即可定位。
static LAST_LOG_SITE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// 最近一次日志的调用点返回地址（0 = 还没有日志）。
pub fn last_log_site() -> usize {
    LAST_LOG_SITE.load(Ordering::Relaxed)
}

/// 所有级别宏的统一入口。
///
/// 1. 无论是否达到输出阈值，先把格式化结果记录进环形缓冲（崩溃回读需要）；
/// 2. 达到阈值才转发到统一 console。
#[inline(never)]
pub fn __log(level: LogLevel, args: fmt::Arguments) {
    // 记录调用点：`return_address()` 取的是**本函数**的返回地址，即调用点。`#[inline(never)]`
    // 保证它真的是调用点而不是被内联后的某个中间位置。
    // SAFETY：只读取返回地址，不改变控制流、不解引用。
    LAST_LOG_SITE.store(
        unsafe { core::intrinsics::return_address() } as usize,
        Ordering::Relaxed,
    );
    // 格式化进栈缓冲；超长时由 truncate_finish 回退到字符边界并追加
    // 截断标记（KM1/KM3：截断必须可见、可观测，且绝不产生非法 UTF-8）。
    let mut buf = [0u8; LINE_CAP];
    let mut w = crate::console::StackWriter {
        buf: &mut buf,
        len: 0,
        truncated: false,
    };
    let _ = fmt::Write::write_fmt(&mut w, args);
    let (raw_len, truncated) = (w.len, w.truncated);
    drop(w); // 结束对 buf 的可变借用，收尾需要重借
    // 为行尾换行符保留 1 字节（reserve=1）。
    let n = crate::console::truncate_finish(&mut buf, raw_len, truncated, 1);
    buf[n] = b'\n';

    {
        let ring = LOG_RING.lock();
        if ring.is_full() {
            let _ = ring.pop(); // 淘汰最旧一条，保留最后 N 条
        }
        let mut line = [0u8; LINE_CAP];
        line[..=n].copy_from_slice(&buf[..=n]);
        let _ = ring.push(line);
    }

    if enabled(level) {
        // 输出到统一 console：复用已格式化的行（`buf[..=n]` 含 `\n`），
        // 避免二次格式化（T2 回归教训）。经原始字节路径下发——收尾已保证
        // 字符边界完整，文本 sink 的 lossy 转换走零分配 Borrowed 分支；
        // 此前 from_utf8().unwrap_or("") 在切点落进多字节字符时会整行蒸发。
        // 走**按级别过滤**的入口：屏幕只要 Warn+，串口要全量（见
        // Console::min_log_level）。此前走无差别 write_bytes，于是内核 Info
        // 日志会插进用户正在写的命令行里（实测缺陷）。
        crate::console::write_log_bytes(level, &buf[..=n]);
    }
}

/// 按从旧到新的顺序**流式回放**环形日志缓冲（读后清空）。
///
/// 用于 panic/崩溃时打印最后 N 条日志。输出到统一 console。
/// KA2 修复：此前把全部行先聚合进 `LINE_CAP*4`（1KB）栈缓冲再一次性输出，
/// 只能装下最旧的 ~4 行——恰好丢掉被 panic 打断前最后发生、诊断价值最高
/// 的日志。现改为逐行弹出、逐行直写：不设聚合缓冲，行数再多也完整回放，
/// 时序天然保持从旧到新；每行字节在入环时已保证字符边界完整，经
/// [`crate::console::write_bytes`] 下发无校验丢失面。
/// 锁语义：环形缓冲被其它上下文持有时**跳过回读**而非自旋——panic 路径可能
/// 正是那个持锁者中断路径的受害者，自旋等自己 = 永久死锁（kernel1.md KA1）。
/// 代价是崩溃现场缺一段日志，可接受；主诊断（panic 消息 + 回溯）不经过此锁。
pub fn dump_crash_log() {
    let Some(ring) = LOG_RING.try_lock() else {
        crate::console::write_str("[crashlog] ring buffer lock held; skipping dump\n");
        return;
    };
    while let Some(line) = ring.pop() {
        let n = line.iter().position(|&b| b == 0).unwrap_or(line.len());
        crate::console::write_bytes(&line[..n]);
    }
}

// ---------- 级别宏 ----------

/// `debug!`：细节/调试信息。
#[macro_export]
macro_rules! debug {
    ($($arg:tt)*) => {
        $crate::log::__log($crate::log::LogLevel::Debug, format_args!($($arg)*))
    };
}

/// `info!`：正常流程的关键节点。
#[macro_export]
macro_rules! info {
    ($($arg:tt)*) => {
        $crate::log::__log($crate::log::LogLevel::Info, format_args!($($arg)*))
    };
}

/// `warn!`：可恢复的异常。
#[macro_export]
macro_rules! warn {
    ($($arg:tt)*) => {
        $crate::log::__log($crate::log::LogLevel::Warn, format_args!($($arg)*))
    };
}

/// `error!`：错误。
#[macro_export]
macro_rules! error {
    ($($arg:tt)*) => {
        $crate::log::__log($crate::log::LogLevel::Error, format_args!($($arg)*))
    };
}

// ---------- 单元测试 ----------

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::{String, ToString};
    use std::sync::Mutex;
    use std::vec::Vec;

    /// 全局测试锁：串行化涉及全局 `LOG_RING`/`LEVEL` 的测试。
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    /// 读空环形缓冲并返回各行文本。
    fn drain_lines() -> Vec<String> {
        let ring = LOG_RING.lock();
        let mut v = Vec::new();
        while let Some(line) = ring.pop() {
            let n = line.iter().position(|&b| b == 0).unwrap_or(line.len());
            v.push(String::from_utf8_lossy(&line[..n]).to_string());
        }
        v
    }

    #[test]
    fn level_filtering() {
        let _g = TEST_LOCK.lock().unwrap();
        set_level(LogLevel::Warn);
        assert!(!enabled(LogLevel::Info));
        assert!(!enabled(LogLevel::Debug));
        assert!(enabled(LogLevel::Warn));
        assert!(enabled(LogLevel::Error));
        set_level(LogLevel::Off);
        assert!(!enabled(LogLevel::Error));
        set_level(LogLevel::Info);
        assert!(enabled(LogLevel::Info));
    }

    #[test]
    fn ring_records_even_when_filtered() {
        let _g = TEST_LOCK.lock().unwrap();
        set_level(LogLevel::Off); // 输出全部关闭
        LOG_RING.lock().clear();
        __log(LogLevel::Debug, format_args!("hidden debug"));
        __log(LogLevel::Error, format_args!("visible error"));
        // 环形缓冲仍记录全部级别
        let lines = drain_lines();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("hidden debug"));
        assert!(lines[1].contains("visible error"));
        set_level(LogLevel::Info);
    }

    #[test]
    fn ring_evicts_oldest_when_full() {
        let _g = TEST_LOCK.lock().unwrap();
        LOG_RING.lock().clear();
        for i in 0..(RING_LINES + 10) {
            __log(LogLevel::Info, format_args!("line {}", i));
        }
        let lines = drain_lines();
        assert_eq!(lines.len(), RING_LINES);
        // 最旧的一条被淘汰，最后一条保留
        assert!(lines[0].contains(&format!("line {}", 10)));
        assert!(
            lines
                .last()
                .unwrap()
                .contains(&format!("line {}", RING_LINES + 9))
        );
    }

    #[test]
    fn macros_dispatch_to_ring() {
        let _g = TEST_LOCK.lock().unwrap();
        set_level(LogLevel::Debug);
        LOG_RING.lock().clear();
        info!("boot stage {} done", 1);
        warn!("degraded mode");
        error!("device {} failed", 3);
        debug!("detail {}", 0xAB);
        let lines = drain_lines();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].contains("boot stage 1 done"));
        assert!(lines[1].contains("degraded mode"));
        assert!(lines[2].contains("device 3 failed"));
        assert!(lines[3].contains("detail 171"));
    }

    #[test]
    fn long_line_truncated() {
        let _g = TEST_LOCK.lock().unwrap();
        LOG_RING.lock().clear();
        let long = "x".repeat(LINE_CAP * 2);
        __log(LogLevel::Info, format_args!("{long}"));
        let lines = drain_lines();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].len() <= LINE_CAP);
        assert!(lines[0].ends_with('\n'));
    }

    #[test]
    fn exact_capacity_line_reserves_newline_slot() {
        let _g = TEST_LOCK.lock().unwrap();
        LOG_RING.lock().clear();
        // 恰好填满 LINE_CAP（未触发 StackWriter 截断标志）时，收尾必须
        // 为行尾换行符预留 1 字节（S19 回归：旧实现 buf[LINE_CAP]=b'\n'
        // 越界写，debug panic / release 内存破坏）。
        let exactly = "x".repeat(LINE_CAP);
        __log(LogLevel::Info, format_args!("{exactly}"));
        let lines = drain_lines();
        assert_eq!(lines.len(), 1);
        let line = &lines[0];
        assert!(line.len() <= LINE_CAP, "recorded line exceeds LINE_CAP");
        assert!(line.ends_with('\n'), "line must end with newline");
        // 内容+换行超出 LINE_CAP 的容量，必须走显式截断标记（KM3：
        // 静默截断即伪交付），而不是静默丢字节。
        assert!(
            line.contains("[truncated]"),
            "capacity-overflow must be visibly truncated"
        );
    }

    #[test]
    fn one_short_of_capacity_is_not_truncated() {
        let _g = TEST_LOCK.lock().unwrap();
        LOG_RING.lock().clear();
        // 内容恰好 LINE_CAP-1：与换行符合计 == LINE_CAP，应完整保留、
        // 不得出现截断标记（防止修复误伤正常路径）。
        let near = "y".repeat(LINE_CAP - 1);
        __log(LogLevel::Info, format_args!("{near}"));
        let lines = drain_lines();
        assert_eq!(lines.len(), 1);
        let line = &lines[0];
        assert!(line.ends_with('\n'));
        assert!(
            !line.contains("[truncated]"),
            "LINE_CAP-1 content must not be truncated"
        );
        assert_eq!(line.len(), LINE_CAP, "content+newline should fill LINE_CAP");
    }

    #[test]
    fn dump_does_not_panic() {
        let _g = TEST_LOCK.lock().unwrap();
        set_level(LogLevel::Off);
        LOG_RING.lock().clear();
        __log(LogLevel::Warn, format_args!("pre-crash {}", 42));
        dump_crash_log(); // 只验证不 panic（无 sink 时空转）
        set_level(LogLevel::Info);
    }

    // ---- KM1/KM3/KA2：溢出治理与崩溃回读的回归面 ----

    /// console 捕获 sink：把全部输出字节收进进程内缓冲，供断言。
    static CAPTURE: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    fn capture_sink(s: &str) {
        CAPTURE.lock().unwrap().extend_from_slice(s.as_bytes());
    }
    /// 注册捕获 sink（幂等；注册后全程驻留——console 无注销 API，
    /// 其余测试只清空 CAPTURE 不受残留影响）。
    fn ensure_capture_sink() {
        use std::sync::Once;
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            let registered: fn(&str) = capture_sink;
            assert!(crate::console::register(registered), "capture sink slot");
        });
    }

    #[test]
    fn truncation_carries_marker_and_counts() {
        let _g = TEST_LOCK.lock().unwrap();
        ensure_capture_sink();
        CAPTURE.lock().unwrap().clear();
        LOG_RING.lock().clear();
        set_level(LogLevel::Info); // 让 console 路径同步走一遍
        let before = crate::console::truncation_count();
        let long = "x".repeat(LINE_CAP * 2);
        __log(LogLevel::Info, format_args!("{long}"));
        // 截断计数恰好 +1（KM3 可观测性）
        assert_eq!(crate::console::truncation_count(), before + 1);
        // 环形缓冲内的行带标记、不超容量、以换行结尾
        let lines = drain_lines();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].ends_with(" ...[truncated]\n"), "got tail {:?}", &lines[0][lines[0].len() - 24..]);
        assert!(lines[0].len() <= LINE_CAP);
    }

    #[test]
    fn truncation_cut_lands_on_char_boundary() {
        let _g = TEST_LOCK.lock().unwrap();
        LOG_RING.lock().clear();
        // 多字节字符铺满超限：旧实现在任意字节位截断，切进字符内部时
        // console 路径整行蒸发；新实现必须回退到边界再打标记。
        let long = "你".repeat(LINE_CAP);
        __log(LogLevel::Info, format_args!("{long}"));
        let lines = drain_lines();
        assert_eq!(lines.len(), 1);
        let body = lines[0].strip_suffix('\n').unwrap();
        let prefix = body.strip_suffix(" ...[truncated]").expect("marker present");
        // 标记之前的前缀必须是合法 UTF-8（无半个字符的残骸）
        assert!(core::str::from_utf8(prefix.as_bytes()).is_ok());
    }

    #[test]
    fn dump_replays_every_line_oldest_to_newest() {
        let _g = TEST_LOCK.lock().unwrap();
        ensure_capture_sink();
        set_level(LogLevel::Off); // 输出全关：capture 里只应有 dump 回放内容
        LOG_RING.lock().clear();
        CAPTURE.lock().unwrap().clear();
        for i in 0..RING_LINES {
            __log(LogLevel::Debug, format_args!("crash-line-{:03}", i));
        }
        assert_eq!(LOG_RING.lock().len(), RING_LINES);
        dump_crash_log();
        let text = String::from_utf8(CAPTURE.lock().unwrap().clone()).unwrap();
        // KA2 核心：全部 N 行完整回放（不再被聚合缓冲裁掉最新现场），
        // 且时序从旧到新。
        for i in 0..RING_LINES {
            assert!(
                text.contains(&format!("crash-line-{i:03}")),
                "line {i} missing from replay"
            );
        }
        let first = text.find("crash-line-000").unwrap();
        let last = text.find("crash-line-063").unwrap();
        assert!(first < last, "replay must be oldest-to-newest");
        // 读后清空语义保持
        assert!(LOG_RING.lock().is_empty());
        set_level(LogLevel::Info);
    }

    #[test]
    fn within_cap_line_never_marked_or_counted() {
        let _g = TEST_LOCK.lock().unwrap();
        LOG_RING.lock().clear();
        let before = crate::console::truncation_count();
        let ok = "y".repeat(LINE_CAP - 32);
        __log(LogLevel::Info, format_args!("{ok}"));
        let lines = drain_lines();
        assert_eq!(lines.len(), 1);
        assert!(!lines[0].contains("[truncated]"));
        assert_eq!(crate::console::truncation_count(), before, "no spurious count");
    }

    // ---- 6.1 日志隔离：按 sink 分级（TDD，先红后绿）----

    /// 可声明「最低接收级别」的测试 sink（各自独立缓冲，故能分别断言）。
    struct LevelSink {
        min: LogLevel,
        buf: &'static Mutex<Vec<u8>>,
    }
    impl crate::console::Console for LevelSink {
        fn name(&self) -> &'static str { "level-test" }
        fn write_str(&self, s: &str) {
            self.buf.lock().unwrap().extend_from_slice(s.as_bytes());
        }
        fn min_log_level(&self) -> LogLevel { self.min }
    }
    static SINK_ALL: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    static SINK_WARN: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    static SINK_RECEIVER_ALL: LevelSink = LevelSink { min: LogLevel::Debug, buf: &SINK_ALL };
    static SINK_RECEIVER_WARN: LevelSink = LevelSink { min: LogLevel::Warn, buf: &SINK_WARN };
    fn ensure_level_sinks() {
        use std::sync::Once;
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            assert!(crate::console::register_console(&SINK_RECEIVER_ALL));
            assert!(crate::console::register_console(&SINK_RECEIVER_WARN));
        });
    }

    /// **核心判据**：Info 级日志只有「全收 sink」拿得到；Warn/Error 两者都拿到。
    ///
    /// 这条锁定的是「屏幕只收 Warn+」这一行为——它修复的实测缺陷是
    /// 「用户在 shell 里打字，突然插进一行内核 Info 日志」。
    #[test]
    fn log_level_filters_per_sink() {
        let _g = TEST_LOCK.lock().unwrap();
        ensure_level_sinks();
        SINK_ALL.lock().unwrap().clear();
        SINK_WARN.lock().unwrap().clear();
        set_level(LogLevel::Debug); // 全局放行，确保过滤只发生在 sink 层

        __log(LogLevel::Info, format_args!("info-line-marker"));
        let all = String::from_utf8_lossy(&SINK_ALL.lock().unwrap()).to_string();
        let warn = String::from_utf8_lossy(&SINK_WARN.lock().unwrap()).to_string();
        assert!(all.contains("info-line-marker"), "全收 sink 必须收到 Info，实得 {all:?}");
        assert!(!warn.contains("info-line-marker"), "Warn 级 sink 不得收到 Info，实得 {warn:?}");

        SINK_ALL.lock().unwrap().clear();
        SINK_WARN.lock().unwrap().clear();
        __log(LogLevel::Error, format_args!("error-line-marker"));
        let all2 = String::from_utf8_lossy(&SINK_ALL.lock().unwrap()).to_string();
        let warn2 = String::from_utf8_lossy(&SINK_WARN.lock().unwrap()).to_string();
        assert!(all2.contains("error-line-marker"), "全收 sink 必须收到 Error");
        assert!(warn2.contains("error-line-marker"), "Warn 级 sink 必须收到 Error（更紧急），实得 {warn2:?}");
    }

    /// 用户输出**不受级别过滤**：它走 `write_bytes`，任何 sink 都必须收到。
    /// 若这条坏了 = 用户看不见自己的输出（S09 可用性事故）。
    #[test]
    fn user_output_bypasses_level_filter() {
        let _g = TEST_LOCK.lock().unwrap();
        ensure_level_sinks();
        SINK_WARN.lock().unwrap().clear();
        set_level(LogLevel::Debug);
        crate::console::write_bytes(b"user-stdout-marker\n");
        let warn = String::from_utf8_lossy(&SINK_WARN.lock().unwrap()).to_string();
        assert!(warn.contains("user-stdout-marker"), "用户输出不得被级别过滤，实得 {warn:?}");
    }

    // ---- J-TOKEN-C：守护 stdout 只进诊断 sink（TDD，先红后绿）----

    /// 可声明「是不是诊断 sink」的测试 sink。
    struct DiagSink {
        diag: bool,
        buf: &'static Mutex<Vec<u8>>,
    }
    impl crate::console::Console for DiagSink {
        fn name(&self) -> &'static str { "diag-test" }
        fn write_str(&self, s: &str) {
            self.buf.lock().unwrap().extend_from_slice(s.as_bytes());
        }
        fn is_diagnostic_sink(&self) -> bool { self.diag }
    }
    static D_SERIAL: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    static D_SCREEN: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    static D_SINK_SERIAL: DiagSink = DiagSink { diag: true, buf: &D_SERIAL };
    static D_SINK_SCREEN: DiagSink = DiagSink { diag: false, buf: &D_SCREEN };
    fn ensure_diag_sinks() {
        use std::sync::Once;
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            assert!(crate::console::register_console(&D_SINK_SERIAL));
            assert!(crate::console::register_console(&D_SINK_SCREEN));
        });
    }

    /// **核心判据**：守护 stdout 走 `write_bytes_diagnostic` 时，只有诊断 sink 收到；
    /// 而普通用户输出走 `write_bytes` 时，两者都必须收到。
    ///
    /// 这锁定的是 ADR-043 决策 2 的那条策略：非 owner 输出「转日志、不丢弃」。
    /// 若这条坏了，用户会在 shell 里被守护心跳打断（本轮修复的实测缺陷）。
    #[test]
    fn daemon_stdout_reaches_only_diagnostic_sink() {
        let _g = TEST_LOCK.lock().unwrap();
        ensure_diag_sinks();
        D_SERIAL.lock().unwrap().clear();
        D_SCREEN.lock().unwrap().clear();

        crate::console::write_bytes_diagnostic(b"daemon-heartbeat\n");
        let ser = String::from_utf8_lossy(&D_SERIAL.lock().unwrap()).to_string();
        let scr = String::from_utf8_lossy(&D_SCREEN.lock().unwrap()).to_string();
        assert!(ser.contains("daemon-heartbeat"), "诊断 sink 必须收到守护 stdout，实得 {ser:?}");
        assert!(!scr.contains("daemon-heartbeat"), "屏幕 sink 不得收到守护 stdout，实得 {scr:?}");

        // 普通用户输出不受影响：两个 sink 都要收到。
        D_SERIAL.lock().unwrap().clear();
        D_SCREEN.lock().unwrap().clear();
        crate::console::write_bytes(b"user-output-marker\n");
        let ser2 = String::from_utf8_lossy(&D_SERIAL.lock().unwrap()).to_string();
        let scr2 = String::from_utf8_lossy(&D_SCREEN.lock().unwrap()).to_string();
        assert!(ser2.contains("user-output-marker"), "诊断 sink 也要收到用户输出");
        assert!(scr2.contains("user-output-marker"), "屏幕必须收到用户输出，实得 {scr2:?}");
    }
}
