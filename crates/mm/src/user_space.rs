//! 用户地址空间（每进程独立虚拟地址空间）。
//!
//! M1 里程碑：为进程提供独立的用户地址空间。
//! - 通过 `PT::new()` 从当前内核页表派生（继承内核映射，用户半区为空）——ADR-007/ADR-003。
//! - 提供用户区映射/解映射/翻译 API，区分用户映射（带 `user` 标志）。
//! - 记录已声明的用户区域（Area），为 M1.3 按需分页提供基础。
//! - M1.3 按需分页：支持"预留区域（present=0）"语义，缺页时按需补页。
//!
//! 泛型 `PT: PageTable` 使其不绑定具体架构（ADR-007）。
//! `PT::Error` 需可从 `klib::error::Error` 构造（ADR-010，统一错误码）。

use alloc::vec::Vec;

use arch::{
    ActivePageTable, PageFlags, PageSize, PageTable, PhysAddr, PhysFrame, VirtAddr, phys_to_virt,
};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use klib::error::Error;
use klib::sync::irq::IrqSpinLock;

use crate::{allocate_frame, deallocate_frame};

/// 用户地址空间默认边界。x86-64 低半区为 bit63=0 的 128TiB。
pub const USER_BASE: u64 = 0x0000_0000_0000_0000;
pub const USER_TOP: u64 = 0x0000_8000_0000_0000; // 128TiB，x86-64 低半区边界

/// 用户缓冲区的访问意图（内核侧 STAC 拷贝预校验用）。
///
/// 方向决定校验强度：读意图只要求"已映射 + user 位"；写意图额外要求可写位
/// （present 但只读的页——如 COW 共享页——对内核侧写入同样会在内核态触发
/// #PF，必须在校验阶段就拒绝）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UserAccess {
    /// 内核从用户缓冲区读取（`copy_from_user` 方向）。
    Read,
    /// 内核向用户缓冲区写入（`copy_to_user` 方向）。
    Write,
}

/// 用户栈顶（低半区高地址）。栈向下增长，固定栈顶便于 `_start` 组装参数。
pub const USER_STACK_TOP: u64 = 0x0000_7fff_0000_0000;
/// 用户堆基址（`brk` 的初始断点）。
pub const USER_HEAP_BASE: u64 = 0x0000_0001_0000_0000;
/// 默认用户栈大小（预留区域，按需分页）。
pub const DEFAULT_STACK_SIZE: u64 = 1 * 1024 * 1024; // 1MiB（ADR-049 起为**增长上限**，不再前置提交）

/// 信号 restorer（trampoline）保留区虚拟地址（ADR-034 §2.5 / PRE-3）。
///
/// 位于低半区高地址、栈（USER_STACK_TOP 向下增长）之上的专页，exec 时安装
/// restorer 机器码。固定地址便于进程对象 `Process::trampoline` 指向与 S1-6
/// sigreturn 的地址校验。
pub const SIGNAL_RESTORER_ADDR: u64 = USER_TOP - 0x1000;

/// restorer 机器码：`mov rax, SYS_SIGNAL_RETURN; int 0x80; ud2`（11 字节）。
///
/// - `48 C7 C0 84 00 00 00`：`mov rax, 0x84`（SYS_SIGNAL_RETURN）
/// - `CD 80`：`int 0x80`（rt_sigreturn 软中断）
/// - `0F 0B`：`ud2`（帧损坏兜底停机，防落到垃圾）
///
/// handler 正常 `ret` 即弹 `SignalFrame.restorer_return` 落到此处，restorer
/// 调用 rt_sigreturn 恢复被信号打断的现场。
pub const SIGNAL_RESTORER_CODE: [u8; 11] = [
    0x48, 0xC7, 0xC0, 0x84, 0x00, 0x00, 0x00, // mov rax, 0x84
    0xCD, 0x80, // int 0x80
    0x0F, 0x0B, // ud2
];

/// 单页属性查询结果（[`UserAddressSpace::query_page`] 返回，SYS_MEMORY_QUERY
/// 后端）。字段来自页表真值，不做任何推断。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PageQuery {
    /// 页表项 present。`query_page` 对 present=0 的 PTE 返回 `None`，
    /// 故经由 `Some` 路径观察到的本字段恒为 true——保留字段以稳定 ABI 投影。
    pub present: bool,
    /// 用户态可访问（PTE user 位）。
    pub user: bool,
    /// 可写（PTE rw 位）。
    pub writable: bool,
}

/// mmap 虚拟地址区间（预留区，按需分页）。
#[derive(Clone, Copy)]
pub struct MmapRegion {
    /// 起始虚拟地址。
    pub start: u64,
    /// 结束虚拟地址（不含）。
    pub end: u64,
}

/// 用户区来源。`munmap` 只允许释放由匿名 `mmap` 创建的区域，防止用户进程
/// 解除 ELF、堆或用户栈等由其专属生命周期管理的映射。
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UserAreaKind {
    /// 加载器或内核在指定虚拟地址建立的映射。
    Fixed,
    /// 堆、栈等按需分页保留区；由对应的专用 API 收缩/销毁。
    Reserved,
    /// `mmap` 创建的匿名按需分页区域；可经 `munmap` 释放。
    AnonymousMmap,
    /// **文件映射页缓存**：页映射的是**内核文件页缓存**里的帧，帧不归本地址空间所有。
    ///
    /// 与 `DeviceMmap` 同一所有权纪律：销毁/回收只清 PTE，绝不 `deallocate_frame`。
    /// 差别在语义归属——这些帧由内核全局文件页表持有（跨进程共享同一份物理页），
    /// 生命周期独立于任何单个地址空间。
    ///
    /// 诚实限制（第一版）：**文件页表不回收**（无淘汰）。容量 = 被映射过的不同文件页总量，
    /// 即一个只有增量、没有淘汰的页缓存。要淘汰必须加引用计数与按内存压力触发的回收。
    FileMmap,
    /// 设备 MMIO 映射（K2 `map_mmio_user`）：页**真实映射**设备物理帧，
    /// 帧不归本地址空间所有——销毁/回收只清 PTE，绝不 `deallocate_frame`
    /// （与 shm 同一所有权纪律）。
    DeviceMmap,
    /// **可增长的用户栈**（ADR-049）：`limit_bottom` 是允许向下增长的下界。
    ///
    /// 为什么需要它：栈按需分页，但"预留即提交"会把整段上限（4 MiB）一次性计入承诺，
    /// 使每进程成本几乎全由栈预留决定（实测占 93%），进程数上限因此被栈尺寸绑架。
    /// 本变体把"已预留"与"可增长上限"分开：只有**已经触碰过**的页提交承诺，缺页时
    /// 按页扩展预留，并在**扩展点**确定性提交/拒绝（保留"请求点拒绝"语义，见
    /// `check_area_quota` 文档）。
    Stack {
        /// 允许增长到的下界（含）；故障低于此即视为越界（由上层终止进程）。
        limit_bottom: VirtAddr,
    },
    /// 用户态驱动 DMA 一致性缓冲（阶段二 `alloc_dma_user`）：页**真实映射**
    /// 由本内核分配的 RAM 物理帧（`allocate_frames`），以不可缓存(PCD)呈现，
    /// 保证 CPU 写对总线 DMA 可见（x86 一致性 DMA 语义）。**帧归本地址空间
    /// 所有**——与 DeviceMmap 相反，销毁/回收时 unmap + `deallocate_frame`
    /// （与匿名区同归还纪律）。
    ///
    /// 携带**分配时使用的 buddy 阶数**（S3）：该缓冲是 `allocate_frames(order)`
    /// 取得的**单个连续块**（覆盖 `2^order` 页），故归还必须用**同一个 order**
    /// 整块释放。此前按页 `deallocate_frame` 是错的——非基址页根本不属于 order 0，
    /// 逐页归还既破坏 buddy 记账（实测会**多还**帧），又在 `npages` 非 2 的幂时
    /// 泄漏尾页。阶数随区域记账保存，使"怎么借的就怎么还"成为结构性保证，
    /// 而非调用方需要记住的约定。
    DmaBuffer { order: usize },
}

/// 用户区映射记录（按需分页 / 统计用）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UserArea {
    /// 起始虚拟地址（页对齐）。
    pub start: VirtAddr,
    /// 结束虚拟地址（不含，页对齐）。
    pub end: VirtAddr,
    /// 预留对齐粒度声明（MM5 语义定案）。
    ///
    /// 这是补页路径**优先尝试**的对齐粒度（2M 区先试 ORDER_2M 直通），不是
    /// 对实际叶粒度的承诺：直通失败（物理连续大块缺席）时按需补页会退化为
    /// 4K 逐页补齐，同一区域内 2M/4K 叶混用是**定案的合法状态**——后续补页
    /// 以 `translate` 探测跳过已映射页收敛，不依赖本字段的叶粒度含义。消费方
    /// （对齐计算/统计）不得把它当"区域内每一叶的实际大小"使用。
    pub size: PageSize,
    /// 权限标志。
    pub flags: PageFlags,
    /// 是否按需分页（`true` = 预留区域，尚未映射，访问时补页）。
    pub demand_paging: bool,
    /// 区域的所有权与释放策略。
    pub kind: UserAreaKind,
}

/// 写时复制（COW）共享页记账：一个已映射但被多个地址空间共享、只读的叶页。
///
/// `clone_cow` 把父用户区叶帧共享给子地址空间时记录在此；任一方对该页写入
/// 触发 #PF，`handle_page_fault` 据此分配新帧复制内容、改回可写独立映射，
/// 并从记账移除（该页此后归本地址空间私有）。
#[derive(Clone, Copy)]
pub struct CowPage {
    /// 虚拟地址（页对齐）。
    pub vaddr: u64,
    /// 当前共享的物理帧地址。
    pub phys: u64,
    /// 该页完整权限（含可写位，COW 复制后恢复）。
    pub flags: PageFlags,
}

/// 共享内存（shm）映射记账：本地址空间把某 shm 对象的物理帧映射到的区间。
///
/// 与 `areas` 分离：shm 帧归 shm 对象所有（多个进程共享），解映射/进程销毁时
/// **不能**释放这些帧（否则破坏其它进程的共享视图），故单独记账、单独清理。
#[derive(Clone, Copy)]
pub struct ShmMap {
    /// shm 对象 id。
    pub id: u64,
    /// 起始虚拟地址（页对齐）。
    pub vaddr: u64,
    /// 结束虚拟地址（不含，页对齐）。
    pub end: u64,
}

/// shm 映射所有权钩子（ipc1 IA1 / ADR-019）。
///
/// mm 只负责"本地址空间持有哪些映射条目"的事实；**引用计数归 ipc 对象表所
/// 有**——fork 继承与销毁清账时经本钩子通知对象所有方增减 refs。kernel 适配
/// 层在 init 时注入实现（mm 不反向依赖 ipc，依赖方向保持单向）。
pub trait ShmMappingHooks: Send + Sync {
    /// 本地址空间新继承了 `ids` 中每条映射（fork 成功路径，每条目一个元素）。
    fn on_mappings_acquired(&self, ids: &[u64]);
    /// 本地址空间销毁，`ids` 中每条映射随之消失（每条目一个元素）。
    fn on_mappings_released(&self, ids: &[u64]);
}

static SHM_HOOKS: IrqSpinLock<Option<&'static dyn ShmMappingHooks>> = IrqSpinLock::new(None);

/// 注入 shm 所有权钩子（kernel 启动时一次）。未注入时 clone/destroy 的钩子
/// 调用点以告警可见——静默跳过会掩盖 refs 漂移。
pub fn set_shm_mapping_hooks(hooks: &'static dyn ShmMappingHooks) {
    *SHM_HOOKS.lock() = Some(hooks);
}

fn shm_hooks_notify_acquired(ids: &[u64]) {
    if ids.is_empty() {
        return;
    }
    match SHM_HOOKS.lock().as_ref() {
        Some(h) => h.on_mappings_acquired(ids),
        None => klib::warn!(
            "[mm] {} shm mapping(s) inherited but ShmMappingHooks not installed; refs not bumped",
            ids.len()
        ),
    }
}

fn shm_hooks_notify_released(ids: &[u64]) {
    if ids.is_empty() {
        return;
    }
    match SHM_HOOKS.lock().as_ref() {
        Some(h) => h.on_mappings_released(ids),
        None => klib::warn!(
            "[mm] {} shm mapping(s) destroyed but ShmMappingHooks not installed; refs not decremented",
            ids.len()
        ),
    }
}

/// 用户地址空间：持有独立页表 `PT`，管理用户区。
///
/// 自 ADR-035 D4 / PRE-2（T1-4 第一阶段）起，本类型改为**可经 Arc 跨线程共享**：
/// - 页表 `pt`、mmap 游标 `next_mmap`、堆断点 `heap_break`、析构守卫
///   `destroyed` 归入 `core`，由一把内部粗锁 `IrqSpinLock` 保护——所有改动
///   页表结构 / 游标 / 断点 / 析构状态的互操作方法在 `core` 锁内串行执行；
/// - 公开互操作由 `&mut self` 改为 `&self`（内部自锁），从而多个线程可各自持有
///   `Arc<UserAddressSpace>` 并发调用；同一 `Arc` 上的互操作被粗锁互斥。
/// - 集合（`areas`/`cow_pages`/`shm_maps`）保留各自 `spin::Mutex`：纯只读
///   快照方法（统计/配额预检，见下）不触碰 `core`，并发安全依赖自身锁；
///   一切**写者**（改动页表或集合）统一先取 `core` 锁，再在此临界区内完成对
///   集合的成套修改，从而保证 "pt 结构 + next_mmap/heap_break + 三集合一致性"
///   跨操作原子成立（S21 锁语义的显式标注）。
///
/// `IrqSpinLock` 为**不可重入**锁（关中断自旋）；纪律：持有 `core` 锁的方法
/// 内部只准调用本对象 `_locked`/同临界区私有体，禁止再走会重新取 `core` 锁的
/// 公开包装（否则同一 CPU 自旋死锁）。
/// 全局内存承诺账（B1 定案）：全系统所有存活地址空间的「预留即承诺」字节
/// 总和。记账单位是**地址空间生命周期**：fork 克隆时按子空间初始 used 入账，
/// destroy 时按销毁时刻 used 全额退账；存续期区域增减不动账（承诺语义：
/// 按需分页下区域随时可能被触写，unmap 不等于收回承诺）。拒绝点在
/// `check_area_quota`（请求点确定性拒绝，ADR-032/S31）。
///
/// 预算 = 物理内存一半（`global_commit_budget_bytes`）——Linux
/// `overcommit_memory=2` + `overcommit_ratio=50` 同构；本账即 CommitLimit
/// 的用户半区形态。轻度假定：check 与后续 push 之间的窗口允许多个请求各
/// 自通过（无全局提交锁）——Linux mmap 同样无全局锁，账面偏保守可接受。
static GLOBAL_COMMIT_BYTES: AtomicU64 = AtomicU64::new(0);

/// 全局承诺预算字节数 = 物理帧总数 × 帧大小 ÷ 2（S17：比例化默认值，
/// 理由=按需分页下全系统承诺不得超半数物理内存，overcommit_ratio 50%
/// 同构；替代原 64MiB 编译期硬常量——机器内存决定预算，绝不写死）。
fn global_commit_budget_bytes() -> u64 {
    (crate::frame_allocator::total_frames() as u64 * crate::FRAME_SIZE_BYTES) / 2
}

/// 全局承诺预算的**公开只读查询**（B1）：预算随物理内存比例化，测试与
/// 遥测需要运行时真值（编译期常量已废除，S31 确定性判据按运行时计算）。
/// `pub`：只读，无状态（预算是派生值不是可变状态）。
pub fn commit_budget_bytes() -> u64 {
    global_commit_budget_bytes()
}

/// 当前全局承诺账面值（B1 遥测/测试只读）。
pub fn global_committed_bytes() -> u64 {
    GLOBAL_COMMIT_BYTES.load(Ordering::Relaxed)
}

/// 用户态 TLS 模板参数（3P4-1）：由 loader 解析 PT_TLS 后随地址空间携带，
/// 供**每个执行单元**（主线程与后续派生线程）建立各自的 TLS 块。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsParams {
    /// .tdata 初值在进程镜像中的虚拟地址（filesz = 0 时无意义）。
    pub vaddr: u64,
    /// 已初始化部分大小（.tdata）。
    pub filesz: u64,
    /// TLS 块大小（.tdata + .tbss）。
    pub memsz: u64,
    /// 块对齐（ELF 要求 0 或 2 的幂）。
    pub align: u64,
}

/// TCB 尺寸（TLS 块尾）：首字段为线程指针自指针（x86-64 TLS ABI）。
const TCB_SIZE: u64 = 64;

/// 向上对齐（checked；`a` 必须是 2 的幂）。
fn align_up_u64(v: u64, a: u64) -> Option<u64> {
    Some(v.checked_add(a - 1)? & !(a - 1))
}

pub struct UserAddressSpace<PT: PageTable> {
    /// 由粗锁保护的核心可变状态：页表 + 分配游标/断点 + 析构守卫。
    core: IrqSpinLock<AddrCore<PT>>,
    /// 已声明的用户区域。
    areas: spin::Mutex<Vec<UserArea>>,
    /// 写时复制共享页记账（M5 COW）。
    cow_pages: spin::Mutex<Vec<CowPage>>,
    /// 共享内存映射记账（M5 IPC）。
    shm_maps: spin::Mutex<Vec<ShmMap>>,
    /// 本空间已登记进全局承诺账的字节累计（B1）。check_area_quota 通过时
    /// 与全局账同步累加；destroy 时全额退账（S20 对偶面唯一）。原子量：
    /// 本空间内无并发写者（check 调用方串行语义由调用侧保证），全局侧只经
    /// 此字段与全局账对偶。
    committed_bytes: AtomicU64,
    /// 本地址空间的**初始 FS base**（用户态 TLS 线程指针，3P4-1）。
    ///
    /// 由 loader 建立主线程 TLS 块时写入；spawn 在把新进程**入队之前**读取它并
    /// 写进 PCB 的 fs_base。为什么必须随地址空间携带、而不是 spawn 返回后另设：
    /// 入队后别的核可能立刻切入该进程，任何"先入队再设"的写法都有竞态窗口——
    /// 该窗口内进程以 fs_base=0 运行，首次 fs: 访问即 #PF。未建 TLS 块时为 0。
    tls_fs_base: AtomicU64,
    /// 本空间的 TLS 模板（由 loader 写入一次，此后只读）。
    tls_params: spin::Mutex<Option<TlsParams>>,
    /// 每执行单元 TLS 块的 VA 分配游标：自用户栈区之下**向下**增长
    /// （每块不重叠；与 mmap 区向上增长互不干扰）。
    tls_cursor: AtomicU64,
}

/// 地址空间粗锁保护的核心状态（ADR-035 D4）。
///
/// 见 `[UserAddressSpace]` 的锁语义注释：`pt` 结构变更、`next_mmap`/
/// `heap_break` 游标与断点、`destroyed` 析构守卫恒在该锁临界区内读写。
struct AddrCore<PT: PageTable> {
    /// 独立页表（继承内核映射 + 独立用户区）。
    pt: PT,
    /// 下一次 `mmap` 分配的候选虚拟地址（hint，单调向上增长）。
    next_mmap: u64,
    /// 当前堆断点（`brk` 管理；初始为 `USER_HEAP_BASE`）。
    heap_break: u64,
    /// 资源是否已回收（防 `Drop` 与显式 `destroy` 重复释放）。
    destroyed: bool,
}

impl<PT> UserAddressSpace<PT>
where
    PT: PageTable,
    PT::Error: From<Error>,
{
    /// 新建一个用户地址空间：从当前内核页表派生独立页表（ADR-003 纯 spawn）。
    pub fn new() -> Result<Self, PT::Error> {
        let pt = PT::new()?;
        Ok(Self {
            core: IrqSpinLock::new(AddrCore {
                pt,
                // mmap hint 从堆区上方的低地址开始增长（避开栈/堆的固定区）
                next_mmap: USER_HEAP_BASE + 16 * 1024 * 1024,
                heap_break: USER_HEAP_BASE,
                destroyed: false,
            }),
            areas: spin::Mutex::new(Vec::new()),
            cow_pages: spin::Mutex::new(Vec::new()),
            shm_maps: spin::Mutex::new(Vec::new()),
            committed_bytes: AtomicU64::new(0),
            tls_fs_base: AtomicU64::new(0),
            tls_params: spin::Mutex::new(None),
            tls_cursor: AtomicU64::new(USER_STACK_TOP - DEFAULT_STACK_SIZE),
        })
    }

    /// 写本地址空间的初始 FS base（用户态 TLS 线程指针；由 loader 调用）。
    pub fn set_tls_fs_base(&self, base: u64) {
        self.tls_fs_base.store(base, Ordering::Relaxed);
    }

    /// 读本地址空间的初始 FS base（未建 TLS 块时为 0）。
    pub fn tls_fs_base(&self) -> u64 {
        self.tls_fs_base.load(Ordering::Relaxed)
    }

    /// 记录本空间的 TLS 模板（由 loader 解析 PT_TLS 后写入一次；此后只读）。
    pub fn set_tls_params(&self, p: TlsParams) {
        *self.tls_params.lock() = Some(p);
    }

    /// 读本空间的 TLS 模板（无 PT_TLS 的镜像为 None）。
    pub fn tls_params(&self) -> Option<TlsParams> {
        *self.tls_params.lock()
    }

    /// 为**一个执行单元**建立 TLS 块（块 + TCB），返回其 FS base（= TCB 首址）。
    ///
    /// 布局（x86-64 variant II）：`[TLS 块 tls_size][TCB TCB_SIZE]`，FS base 指向 TCB；
    /// TCB 首字段是**线程指针自指针**——编译器 local-exec 序列从 `fs:[0]` 取线程指针，
    /// 再加**负**位移访问变量（实测：自指针若不在 offset 0，`fs:[0]` 读出 0 → 访问
    /// 0xfffffffffffffffc → SIGSEGV）。
    ///
    /// 初值从**本空间自己的镜像**（`p.vaddr`，已被某个 PT_LOAD 映射）读取——主线程
    /// 与派生线程因此共用同一份初值来源，本函数是全系统唯一的块装配实现（S15）。
    ///
    /// VA 分配：自用户栈区之下**向下**逐块分配（每执行单元一块，互不重叠）。
    pub fn alloc_tls_block(&self, p: &TlsParams) -> Result<u64, Error>
    where
        Error: From<PT::Error>,
    {
        if p.memsz == 0 {
            return Err(Error::InvalidParam);
        }
        let block_align = if p.align == 0 { 1 } else { p.align };
        let tls_size = align_up_u64(p.memsz, block_align).ok_or(Error::OutOfRange)?;
        let tp_align = if block_align < 16 { 16 } else { block_align };
        let page = crate::FRAME_SIZE_BYTES;
        let pages = ((tls_size + TCB_SIZE).div_ceil(page)) as usize;
        let region_size = pages as u64 * page;
        let region_end = self
            .tls_cursor
            .fetch_sub(region_size, Ordering::Relaxed);
        let region_start = region_end - region_size;
        let tcb_base = (region_end - TCB_SIZE) & !(tp_align - 1);
        let block_start = tcb_base - tls_size;

        self.reserve_user(
            VirtAddr::new(region_start),
            VirtAddr::new(region_end),
            PageSize::Size4K,
            PageFlags::empty().writable(),
        )
        .map_err(Error::from)?;
        let mut frames: Vec<u64> = Vec::new();
        frames.try_reserve(pages).map_err(|_| Error::OutOfMemory)?;
        for _ in 0..pages {
            match crate::allocate_frame() {
                Some(f) => frames.push(f.start_paddr()),
                None => {
                    for q in frames.iter().rev() {
                        crate::deallocate_frame(PhysFrame::from_paddr_raw(*q));
                    }
                    return Err(Error::OutOfMemory);
                }
            }
        }
        if let Err(e) = self.map_user(
            VirtAddr::new(region_start),
            VirtAddr::new(region_end),
            PageSize::Size4K,
            PageFlags::empty().writable(),
            &frames,
        ) {
            for q in frames.iter().rev() {
                crate::deallocate_frame(PhysFrame::from_paddr_raw(*q));
            }
            return Err(Error::from(e));
        }

        // 块内写字节（VA → 帧 + 页内偏移 → HHDM）。
        let write_byte = |va: u64, b: u8| {
            let idx = ((va - region_start) / page) as usize;
            let po = (va - region_start) % page;
            unsafe { *((frames[idx] + arch::PHYS_OFFSET.get().copied().unwrap_or(0) + po) as *mut u8) = b };
        };
        // 整块清零（.tbss 与 TCB 初值）。
        for &f in frames.iter() {
            unsafe {
                core::ptr::write_bytes(
                    (f + arch::PHYS_OFFSET.get().copied().unwrap_or(0)) as *mut u8,
                    0,
                    page as usize,
                )
            };
        }
        // 初值：从本空间镜像逐字节读（`translate` 走本空间页表）。
        for i in 0..p.filesz {
            let phys = self
                .translate(VirtAddr::new(p.vaddr + i))
                .ok_or(Error::BadAddress)?;
            let b = unsafe { *(phys_to_virt(phys.as_u64()) as *const u8) };
            write_byte(block_start + i, b);
        }
        // TCB 首字段 = 线程指针自指针（x86-64 TLS ABI）。
        let sp = tcb_base.to_le_bytes();
        for i in 0..8u64 {
            write_byte(tcb_base + i, sp[i as usize]);
        }
        // 随地址空间携带主线程 FS base（首次调用即主线程；派生线程各自设置自己的）。
        self.set_tls_fs_base(tcb_base);
        Ok(tcb_base)
    }

    /// 在用户空间映射一段物理页。
    ///
    /// `start`/`end` 必须在用户半区（`USER_BASE..USER_TOP`），否则返回错误。
    /// `phys_frames` 提供每页物理地址，长度需覆盖 `end-start` 的页数。
    /// 公开互操作入口：ADR-035 D4 起由 `&mut self` 改为 `&self`（内部自锁）。
    ///
    /// 获取 `core` 粗锁后把真实工作交给 `[Self::map_user_locked]`。外部调用方
    /// （syscall / loader / 内核直接映射用户区）经本方法进入，受粗锁互斥。
    pub fn map_user(
        &self,
        start: VirtAddr,
        end: VirtAddr,
        size: PageSize,
        flags: PageFlags,
        phys_frames: &[u64],
    ) -> Result<(), PT::Error> {
        // ADR-035 D4：粗锁临界区起点——pt 结构变更 + areas 一致性在此锁内成套完成。
        let mut core = self.core.lock();
        self.map_user_locked(&mut core, start, end, size, flags, phys_frames)
    }

    /// `map_user` 的锁内实现（`_locked` 私有体）。
    ///
    /// 调用方必须已持有 `core` 粗锁（本对象公开包装或同一临界区内互相调用），
    /// 禁止再取本锁的公开包装（IrqSpinLock 不可重入，否则死锁——S21 纪律）。
    fn map_user_locked(
        &self,
        core: &mut AddrCore<PT>,
        start: VirtAddr,
        end: VirtAddr,
        size: PageSize,
        flags: PageFlags,
        phys_frames: &[u64],
    ) -> Result<(), PT::Error> {
        let s = start.as_u64();
        let e = end.as_u64();
        if s < USER_BASE || e > USER_TOP || e <= s {
            return Err(Error::OutOfRange.into());
        }
        // 强制带 user 标志，保证用户态可访问
        let uflags = flags.user();
        let page = size.bytes();
        let count = ((e - s) + page - 1) / page;
        if (phys_frames.len() as u64) < count {
            return Err(Error::InvalidParam.into());
        }
        let mut vaddr = s;
        self.check_area_quota(e - s)?;
        // S18：映射失败必须回滚已映射页。旧实现逐页 `pt.map(...)?`——
        // 中途失败（如中间页表页分配 OOM）会留下**部分映射**且不记录
        // 区域，调用方无从回收，泄漏页表项与页映射。失败时逆序解映射
        // 已建页后再上抛，与 loader 段帧退款纪律一致。
        for &phys in phys_frames.iter().take(count as usize) {
            // **幂等映射**（2026-12-22）：同一虚拟页已指向**同一物理帧**时视为成功。
            //
            // 为什么必须有：ELF 里两个 PT_LOAD 共享一页是**合法**布局（GNU_RELRO、
            // 动态节的 .dynsym/.rela 都常这样）。加载器按段调用本函数，同一页会被要求
            // 映射两次；旧实现直接 `pt.map` → AlreadyExists(17) → 用户侧
            // `cannot execute ...: already exists`。静态程序恰好不共享页，所以一直没暴露。
            //
            // 安全性：映射关系完全相同时重复建立是空操作；**帧不同**仍然如实报错
            // （那才是真的冲突）。
            if let Some(existing) = core.pt.translate(VirtAddr::new(vaddr)) {
                if existing.as_u64() == phys {
                    vaddr += page;
                    continue;
                }
            }
            if let Err(err) = core
                .pt
                .map(VirtAddr::new(vaddr), PhysAddr::new(phys), size, uflags)
            {
                // 逆序解映射已成功建立的页，恢复映射前的页表状态。
                let mut rollback = s;
                while rollback < vaddr {
                    let _ = core.pt.unmap(VirtAddr::new(rollback));
                    rollback += page;
                }
                return Err(err);
            }
            vaddr += page;
        }
        self.areas.lock().push(UserArea {
            start,
            end,
            size,
            flags: uflags,
            demand_paging: false,
            kind: UserAreaKind::Fixed,
        });
        Ok(())
    }

    /// 安装信号 restorer（trampoline）到本地址空间保留区（ADR-034 §2.5 / PRE-3）。
    ///
    /// 分配一物理帧，写入 SIGNAL_RESTORER_CODE 机器码，映射到 SIGNAL_RESTORER_ADDR
    /// （用户半区高地址专页，exec 可见且与栈/堆隔离），返回 restorer 起始虚拟地址
    /// （即 Process::trampoline）。帧归本地址空间所有：销毁时随地址空间回收。
    /// 公开互操作入口（内部自锁，ADR-035 D4）。
    ///
    /// 在整个安装过程（幂等检查 → 分配帧 → 写入机器码 → 映射）持有 `core` 粗锁，
    /// 保证并发安装的幂等原子性；内部映射走 `[Self::map_user_locked]`（同临界区，
    /// 禁止再取 `map_user` 公开包装，IrqSpinLock 不可重入）。
    pub fn install_signal_restorer(&self) -> Result<u64, PT::Error> {
        let start = VirtAddr::new(SIGNAL_RESTORER_ADDR);
        let end = VirtAddr::new(SIGNAL_RESTORER_ADDR + 0x1000);
        let mut core = self.core.lock();
        // 单点幂等：已在保留区映射过则直接返回既有 trampoline 地址。
        // 幂等检查走 core.pt 真值（同临界区，不重入 query_page 的锁）。
        if core.pt.translate_with_flags(VirtAddr::new(SIGNAL_RESTORER_ADDR)).is_some() {
            return Ok(SIGNAL_RESTORER_ADDR);
        }
        let frame = allocate_frame().ok_or(Error::OutOfMemory.into())?;
        // 经 HHDM 直接映射写 restorer 机器码到物理帧。
        let off = arch::PHYS_OFFSET.get().copied().unwrap_or(0);
        unsafe {
            core::ptr::copy_nonoverlapping(
                SIGNAL_RESTORER_CODE.as_ptr(),
                (frame.start_paddr() + off) as *mut u8,
                SIGNAL_RESTORER_CODE.len(),
            );
        }
        // 用户可执行只读页：restorer 仅被执行，不可被用户改写（S09/S31）。
        let flags = PageFlags::empty().user().executable();
        self.map_user_locked(&mut core, start, end, PageSize::Size4K, flags, &[frame.start_paddr()])?;
        Ok(SIGNAL_RESTORER_ADDR)
    }

    /// 声明一个**按需分页**的预留区域：记录区域但不立即映射（present=0）。
    ///
    /// 用户态访问该区域时触发 #PF，由 `handle_page_fault` 按需补页。
    /// `start`/`end` 必须在用户半区且页对齐。
    /// 声明一个按需分页预留区（只写 areas 记账，不触碰 pt——纯集合方法，无需 `core`
    /// 粗锁；自身 `areas` 锁即可）。由公开互操作 / 本对象 `_locked` 体内部调用。
    pub fn reserve_user(
        &self,
        start: VirtAddr,
        end: VirtAddr,
        size: PageSize,
        flags: PageFlags,
    ) -> Result<(), PT::Error> {
        self.reserve_user_with_kind(start, end, size, flags, UserAreaKind::Reserved)
    }

    /// 声明**可增长的用户栈**（ADR-049）：`[start, end)` 是初始预留（提交），
    /// `limit_bottom` 是允许向下增长的下界（栈上限）。
    ///
    /// 故障落在 `[limit_bottom, start)` 时由 `handle_page_fault` 按页扩展预留，
    /// 并在扩展点调用 `check_area_quota`——超预算即**确定性拒绝**（不静默超额，
    /// 也不把失败推迟到进程运行中的任意时刻）。
    pub fn reserve_user_stack(
        &self,
        limit_bottom: VirtAddr,
        start: VirtAddr,
        end: VirtAddr,
        size: PageSize,
        flags: PageFlags,
    ) -> Result<(), PT::Error> {
        if limit_bottom.as_u64() >= start.as_u64() {
            return Err(Error::InvalidParam.into());
        }
        self.reserve_user_with_kind(start, end, size, flags, UserAreaKind::Stack { limit_bottom })
    }

    /// 声明按需分页区，并在区域记录中写入唯一的所有权策略。
    fn reserve_user_with_kind(
        &self,
        start: VirtAddr,
        end: VirtAddr,
        size: PageSize,
        flags: PageFlags,
        kind: UserAreaKind,
    ) -> Result<(), PT::Error> {
        let s = start.as_u64();
        let e = end.as_u64();
        if s < USER_BASE || e > USER_TOP || e <= s {
            return Err(Error::OutOfRange.into());
        }
        let uflags = flags.user();
        self.check_area_quota(e - s)?;
        self.areas.lock().push(UserArea {
            start,
            end,
            size,
            flags: uflags,
            demand_paging: true,
            kind,
        });
        Ok(())
    }

    /// 解除用户空间某虚拟地址的映射，返回被解映射的物理地址。
    ///
    /// 解映射改 pt 结构 → 取 `core` 粗锁后执行（ADR-035 D4 内部自锁）。
    pub fn unmap_user(&self, vaddr: VirtAddr) -> Result<PhysAddr, PT::Error> {
        let mut core = self.core.lock();
        core.pt.unmap(vaddr)
    }

    /// 翻译用户空间虚拟地址 → 物理地址。
    ///
    /// 页表遍历需与并发改页表（同锁内）互斥 → 取 `core` 粗锁（内部自锁，
    /// ADR-035 D4）；否则 reader 可能读到写者半成品页表页/条目。
    pub fn translate(&self, vaddr: VirtAddr) -> Option<PhysAddr> {
        let core = self.core.lock();
        core.pt.translate(vaddr)
    }

    /// 翻译用户空间虚拟地址 → （物理地址，叶层权限标志）。
    ///
    /// 供内核侧验证映射真实性/属性（如 K2 设备窗口的 PCD 断言）。取 `core` 锁
    /// 保证读到与写者一致的页表状态。
    pub fn translate_with_flags(&self, vaddr: VirtAddr) -> Option<(PhysAddr, PageFlags)> {
        let core = self.core.lock();
        core.pt.translate_with_flags(vaddr)
    }

    /// 单页属性查询（KM2：SYS_MEMORY_QUERY 的内核后端）。
    ///
    /// 返回该 4KB 页的页表真值属性；未映射（含 demand 区未触碰）返回 `None`。
    /// 只读页表，不触发补页。读 pt 真值 → 取 `core` 锁（见 `translate`）。
    pub fn query_page(&self, vaddr: u64) -> Option<PageQuery> {
        /// 4KB 页对齐掩码。
        const PAGE_MASK: u64 = !0xFFF;
        let page = VirtAddr::new(vaddr & PAGE_MASK);
        let core = self.core.lock();
        let (_, flags) = core.pt.translate_with_flags(page)?;
        Some(PageQuery {
            present: true,
            user: flags.is_user(),
            writable: flags.is_writable(),
        })
    }

    /// 预校验用户缓冲区 `[start, start + len)` 对给定访问意图是否可被内核
    /// 侧 STAC 拷贝安全访问（EFAULT 路线，arch1.md AR1a）。
    ///
    /// 逐页检查本地址空间页表：
    /// - 页必须**已映射**（present）。按需分页预留区在用户触碰前没有 PTE，
    ///   判为不可访问——这是与 Linux 的成文差异：本项目无异常 fixup 表
    ///   （extable），内核态缺页无法补页，只能在校验阶段如实拒绝。用户程序
    ///   须先触碰自己的缓冲区（如写入）再把它交给 syscall。
    /// - 页必须带 user 权限位。
    /// - [`UserAccess::Write`] 意图额外要求可写位：present 但只读的页对内核
    ///   写入同样会触发内核态 #PF（arch 层对内核态 #PF 一律停机），一并拒绝。
    ///
    /// 校验通过后调用方的拷贝仍须一次性完整执行：本函数不提供并发屏障，
    /// 单线程 syscall 路径内校验与拷贝之间不存在解除映射的第三方。
    pub fn is_range_mapped(&self, start: u64, len: u64, access: UserAccess) -> bool {
        const PAGE_SIZE: u64 = 0x1000;
        if len == 0 {
            return true;
        }
        let Some(end) = start.checked_add(len) else {
            return false;
        };
        if start < USER_BASE || end > USER_TOP || end <= start {
            return false;
        }
        let mut page = start & !(PAGE_SIZE - 1);
        // 逐页遍历改由 `core` 锁保护（与并发改页表互斥，ADR-035 D4）。
        let core = self.core.lock();
        while page < end {
            match core.pt.translate_with_flags(VirtAddr::new(page)) {
                Some((_, flags)) => {
                    if !flags.is_user() {
                        return false;
                    }
                    if access == UserAccess::Write && !flags.is_writable() {
                        return false;
                    }
                }
                None => return false,
            }
            page += PAGE_SIZE;
        }
        true
    }

    /// 主动补页：把 `[start, start + len)` 内**尚未按 `access` 意图就绪**的页
    /// 就地补上（pre-fault，arch1.md AR1a 的语义补全，2026-10）。
    ///
    /// **存在理由**：按需分页意味着"合法但未被触碰 = 无 PTE"。内核侧 STAC 拷贝
    /// 前若只做 [`Self::is_range_mapped`] 的纯存在性检查，会把**合法的** malloc
    /// 缓冲区判成野指针并返回 EFAULT——这是 POSIX 语义错误（Linux 会补页并成功），
    /// tcc 自举实测正是卡在这里（`read` 进刚 malloc 的缓冲 → EFAULT → 目标缓冲
    /// 内容未定义 → 后续 `strncmp` 空指针读）。
    ///
    /// **不新增权限**：本函数复用与真实缺页**完全同一条**策略路径
    /// （[handle_page_fault](Self::handle_page_fault)：COW → 栈增长 → 区域权限 →
    /// 2M/4K 补页）。能被本函数补上的页，用户程序自己触碰也能补上；不在任何已声明
    /// 区域内的地址依旧补不上（野指针照旧 EFAULT）。
    ///
    /// **边界纪律**：
    /// - 返回 `true` 仅表示范围内每一页都已按意图就绪。帧耗尽时
    ///   `handle_page_fault` 的 4K 路径会**部分成功**，此时本函数返回 `false`——
    ///   调用方必须整体拒绝，**绝不允许"部分补页 + 部分拷贝"被当成成功**。
    /// - 不改变承诺记账：配额在区域声明时已提交（ADR-049），补页只消耗物理帧。
    /// - 本函数是**语义补全兼优化**，不是安全边界：调用方仍须随后以
    ///   [`Self::is_range_mapped`] 复核。extable（异常恢复表）落地前的 TOCTOU
    ///   窗口由该复核收窄，演进项见 docs/TODO/kernel-user-access-extable.md。
    ///
    /// **代价**：对已全部驻留的区间，本函数与随后的 `is_range_mapped` 各做一次
    /// 逐页遍历（每页两次页表走查）。这是刻意的：两者语义不同（前者"补齐"、
    /// 后者"复核"），合并会把"补页失败"与"校验失败"两种归因糊成一种。
    pub fn fault_in_range<PC: arch::PageFaultCode>(
        &self,
        start: u64,
        len: u64,
        access: UserAccess,
    ) -> bool {
        let Some((mut page, end)) = fault_plan(start, len) else {
            return false;
        };
        let write = access == UserAccess::Write;
        while page < end {
            // 已就绪（映射存在 + user 位 + 写意图下可写）的页无需补页；其余一律
            // 交给策略层判定——包括"present 但只读 + 写意图"，那正是 COW 页需要
            // `handle_page_fault` 破共享的情形（fork 后子进程读进继承缓冲）。
            let ready = match self.translate_with_flags(VirtAddr::new(page)) {
                Some((_, flags)) => flags.is_user() && (!write || flags.is_writable()),
                None => false,
            };
            if !ready && !self.handle_page_fault(page, PC::synthetic(write)) {
                return false;
            }
            page += 0x1000;
        }
        true
    }

    /// 把本用户地址空间切换为活动页表（装入 CR3）。需 `PT: ActivePageTable`。
    ///
    /// 装载/遍历页表与并发改页表互斥 → 取 `core` 锁。注意这是**瞬时**装载：
    /// 装载期间持锁；恢复 IF 由 IrqSpinLock 保证，避免切表中被中断读到半成品。
    pub fn activate(&self)
    where
        PT: ActivePageTable,
    {
        let core = self.core.lock();
        // S2（SMP 审计）：装载后必须让"本核 CR3 指向这张表"这一事实可被销毁方
        // 观测到，否则 `destroy` 归还中间页表页时无法判断还有没有别的核悬在其上。
        // 顺序（先记录、后写 CR3）由架构层的 `record_current_cr3` + trait 实现共同
        // 保证——此处只负责把"本核槽位"这一信息交给架构层。
        core.pt.activate_tracked();
    }

    /// 顶层页表物理基址（= 装载到 CR3 的值）。
    ///
    /// 供进程进入用户态（`TrapFrame::cr3`）与调度切换时使用。读 pt 顶层物理
    /// 地址——顶层表页地址在空间生命周期内不变（仅内容变），仍取 `core` 锁
    /// 以与写者互斥读取（简单一致，阶段一地基阶段不做读偏载）。
    pub fn page_table_paddr(&self) -> u64 {
        let core = self.core.lock();
        core.pt.paddr()
    }

    /// 已声明用户虚拟区域的总字节数（O(区域数)）。
    ///
    /// MM7 语义澄清（原误名 used_bytes）：这是**虚拟预留量**（virtual size），
    /// 不是驻留集（RSS）——固定 ELF/栈映射与尚未 fault-in 的堆、匿名 mmap
    /// 预留区都按声明范围全额计入。任何把它当 RSS 消费的配额/telemetry 都会
    /// 得到夸大数倍的数字；真实驻留统计需按 PTE present 位逐页核算，待
    /// KA4 配额模型定案时一并引入。已 `munmap` 的范围不在统计中；共享内存
    /// 拥有独立对象生命周期，不属于此账本。
    pub fn declared_bytes(&self) -> u64 {
        self.areas
            .lock()
            .iter()
            .map(|area| area.end.as_u64() - area.start.as_u64())
            .sum()
    }

    /// 已声明的用户区域数（诊断用）。
    pub fn area_count(&self) -> usize {
        self.areas.lock().len()
    }

    /// 在**已预留**区域内定位故障页（demand_paging 且落在 [start, end)）。
    ///
    /// 自持 areas 锁——**调用方不得在持有该锁时调用**（spin 锁不可重入）。
    fn locate_fault_area(&self, vaddr: u64) -> Option<usize> {
        let areas = self.areas.lock();
        areas.iter().position(|a| {
            a.demand_paging && vaddr >= a.start.as_u64() && vaddr < a.end.as_u64()
        })
    }

    /// 栈区**增长**（ADR-049）：故障页落在某个 Stack 区的增长下界之内时，把该区
    /// 的预留起点下移到故障页，并对**新增字节**调用 `check_area_quota`。
    ///
    /// 返回是否成功增长；失败（不在任何栈区的增长范围 / 超预算）即由调用方按非法访问处理。
    /// 调用方须已持有 `core` 粗锁（本函数只动 `areas` 集合与配额原子量）。
    fn try_grow_stack_locked(&self, vaddr: u64) -> bool {
        let mut areas = self.areas.lock();
        let Some(i) = areas.iter().position(|a| match a.kind {
            UserAreaKind::Stack { limit_bottom } => {
                vaddr < a.start.as_u64() && vaddr >= limit_bottom.as_u64()
            }
            _ => false,
        }) else {
            return false;
        };
        let limit_bottom = match areas[i].kind {
            UserAreaKind::Stack { limit_bottom } => limit_bottom.as_u64(),
            _ => return false,
        };
        let Some((new_start, grow)) = plan_stack_growth(areas[i].start.as_u64(), vaddr, limit_bottom)
        else {
            return false;
        };
        // **扩展点确定性拒绝**：超预算即失败，绝不静默超额。
        if self.check_area_quota(grow).is_err() {
            return false;
        }
        areas[i].start = VirtAddr::new(new_start);
        true
    }

    /// 按需补页：处理用户态 #PF。
    ///
    /// 若 `vaddr` 落在某个 `demand_paging=true` 的预留区域内，则分配一个物理页、
    /// 建立映射（present=1），返回 `true`（补页成功，CPU 重试）。
    ///
    /// `code` 是架构层类型化的 #PF 错误码语义视图（ADR-007 / MM6）：本层只经
    /// [`arch::PageFaultCode::is_write`] 查询访问意图，禁止手解位编码。写访问
    /// 对**只读**预留区域会被拒绝，防止对不可写页反复补页导致的物理帧泄漏。
    ///
    /// 非法访问（未预留 / 越界 / 越权）返回 `false`，由上层终止进程。
    pub fn handle_page_fault<PC: arch::PageFaultCode>(&self, vaddr: u64, code: PC) -> bool {
        // ADR-035 D4：补页全程取 core 粗锁——补页会改 pt 结构，必须与并发
        // 互操作（mmap/brk/munmap/destroy 等）互斥；锁内对 areas/cow_pages 的
        // 读写经其各自 spin::Mutex 仍成立（core 与集合为并列字段借用，见 S21）。
        let mut core = self.core.lock();
        // COW 写故障（优先于按需分页）：命中共享页记账且本次为写访问 → 写时复制。
        if code.is_write() {
            let hit = self
                .cow_pages
                .lock()
                .iter()
                .position(|c| vaddr >= c.vaddr && vaddr < c.vaddr + 0x1000);
            if let Some(idx) = hit {
                return self.cow_fault_locked(&mut core, idx);
            }
        }
        // 未命中任何已预留区时，**可增长栈**是唯一允许在已预留范围之外被触碰的区域
        // （ADR-049）：故障页落在某个 Stack 区的增长下界之内 → 下移预留起点并按新增字节
        // 在**请求点**提交配额（超预算即确定性拒绝）。
        // 定位走自持锁的 locate_fault_area（spin 锁不可重入：增长路径要重新取锁，
        // 故不能与外层守卫重叠）。
        let idx = match self.locate_fault_area(vaddr) {
            Some(i) => i,
            None => {
                if !self.try_grow_stack_locked(vaddr) {
                    return false; // 非栈区 / 越界 / 超预算 → 非法访问
                }
                match self.locate_fault_area(vaddr) {
                    Some(i) => i,
                    None => return false,
                }
            }
        };
        let areas = self.areas.lock();
        let area = areas[idx];

        // **PROT_NONE（登记项⑥）：区域「三位全无」= 「存在但不可访问」，任何访问都必须
        // 如实拒绝**（返回 false ⇒ 上层投递 SIGSEGV）。
        //
        // 为什么必须先判这一条：PROT_NONE 的页在页表里是 present 但不带 user 位，CPU 每次都
        // 投保护性 #PF；若这里继续往下走「按需提交」，就会**提交 → iretq 重试 → 再 #PF →
        // 再提交**地死循环（实测：子进程读 PROT_NONE 页后永不返回，只能被 SIGKILL 收场）。
        // 「不可访问」不是「还没提交」——两者必须分开处置。
        //
        // **判据是「三位全无」而不是 `!is_user()`**：普通用户区在 `flags` 里**未必**带 user 位——
        // 提交路径（下方 commit 点）本来就写 `area.flags.user()` 来补这个位，故若干创建点（堆区首建、
        // TLS 区、栈区）存的是 `empty().writable()`。只判 user 会把它们一并否掉（实测回归：
        // 堆区补页被拒 ⇒ init 的 `brk` 永远长不大 ⇒ `heap OOM`，整轮 libccheck 死在第一条断言之前）。
        // 三位全无只有 PROT_NONE 一种来源，故它既准确又不会误伤。
        let af = area.flags;
        if !af.is_user() && !af.is_writable() && !af.is_executable() {
            return false;
        }

        // 校验访问权限：写访问落在不可写区域一律拒绝（语义查询走抽象层
        // PageFlags，不手解位编码——MM6 前半已立的规矩同样适用于本处），
        // 避免"映射出不可写页 → CPU 重试仍写失败 → 再次 #PF → 再分配
        // 新帧覆盖旧 PTE"的无限循环与物理帧泄漏。
        if code.is_write() && !area.flags.is_writable() {
            return false;
        }

        // 1. 2MB 大页直通优化：如果区域本身是 Size2M 且对齐，直接分配 ORDER_2M 物理大页。
        //    MM5 定案：直通失败（无连续物理大块）即退化为下方 4K 逐页补齐——同一
        //    区域内叶粒度混合是该路径的**定案合法状态**，不是异常；`UserArea::size`
        //    只是预留对齐粒度声明，不构成叶粒度承诺（见其字段文档）。
        if area.size == PageSize::Size2M {
            let aligned = area.start.as_u64()
                + ((vaddr - area.start.as_u64()) / area.size.bytes()) * area.size.bytes();
            // S19：2M 大页直通只允许整块落在区域内——若 aligned 块跨出
            // area.end，映射会越出预留边界。强制整块在 [start,end) 内才直通，
            // 否则退化到下方 4K 逐页路径（该路径逐页校验 cur_v < end）。
            let in_area = aligned >= area.start.as_u64()
                && aligned.saturating_add(area.size.bytes()) <= area.end.as_u64();
            if in_area
                && let Some(frame) =
                    crate::frame_allocator::allocate_frames(crate::frame_allocator::ORDER_2M)
            {
                let phys = frame.start_paddr();
                let page_virt = phys_to_virt(phys) as *mut u8;
                unsafe { core::ptr::write_bytes(page_virt, 0, area.size.bytes() as usize) };
                if core
                    .pt
                    .map(
                        VirtAddr::new(aligned),
                        PhysAddr::new(phys),
                        PageSize::Size2M,
                        area.flags.user(),
                    )
                    .is_ok()
                {
                    drop(areas);
                    return true;
                }
                deallocate_frame(frame);
            }
        }

        // 2. 4KB 页按需分配 + 批量预取（Fault-Ahead Prefetch）：
        // 当访问连续堆/栈区时，一次性从 LazyBuddy PerCpuCache 预充连续的最多 4 个物理页，
        // 极大降低连续线性写（如 Vec::push / 扩容）时的连续 #PF 异常触发开销。
        let aligned = area.start.as_u64() + ((vaddr - area.start.as_u64()) / 4096) * 4096;
        let mut mapped_any = false;
        let prefetch_count = 4usize;

        for step in 0..prefetch_count {
            let cur_v = aligned + (step as u64) * 4096;
            if cur_v >= area.end.as_u64() {
                break;
            }
            // 若该虚拟页已映射（可能被之前的操作建立过），跳过
            if core.pt.translate(VirtAddr::new(cur_v)).is_some() {
                continue;
            }

            let Some(frame) = allocate_frame() else {
                break;
            };
            let phys = frame.start_paddr();
            let page_virt = phys_to_virt(phys) as *mut u8;
            unsafe { core::ptr::write_bytes(page_virt, 0, 4096) };

            if core
                .pt
                .map(
                    VirtAddr::new(cur_v),
                    PhysAddr::new(phys),
                    PageSize::Size4K,
                    area.flags.user(),
                )
                .is_ok()
            {
                mapped_any = true;
            } else {
                deallocate_frame(frame);
                break;
            }
        }

        drop(areas);
        mapped_any
    }

    /// 写时复制（COW）页：把当前共享页复制为私有可写页（供 #PF 写故障调用）。
    ///
    /// 流程：先 `unmap` 清掉当前 PTE 并 flush TLB（COW 改映射必须 flush，否则 TLB
    /// 残留"只读→旧帧"条目导致重试仍 #PF、反复复制泄漏）→ 分配新帧并拷贝旧帧
    /// 内容 → 按完整权限（含可写位）重映射为独立页 → 释放对旧共享帧的引用
    /// （refcount 决定是否真正归还，因父子可能仍共享）→ 从 COW 记账移除本页。
    /// `cow_fault` 的锁内实现（`_locked` 私有体）。
    ///
    /// 调用方必须已持有 `core` 粗锁（handle_page_fault 的公开入口已自锁；本对象
    /// 同临界区互相调用禁止再取公开包装——IrqSpinLock 不可重入）。COW 复制会改
    /// pt 结构（unmap/map）并移出记账，故在 core 锁 + cow_pages 锁内成套完成。
    fn cow_fault_locked(&self, core: &mut AddrCore<PT>, idx: usize) -> bool {
        let cow = self.cow_pages.lock()[idx];
        let vaddr = VirtAddr::new(cow.vaddr);
        // unmap 清 PTE + flush TLB，返回当前共享物理帧。
        let old_phys = match core.pt.unmap(vaddr) {
            Ok(p) => p.as_u64(),
            Err(_) => return false,
        };
        // 分配新帧并拷贝旧帧内容。
        let Some(frame) = allocate_frame() else {
            // 物理内存耗尽：恢复原**只读**共享映射。必须用 readonly_flags——
            // 若按 cow.flags（含可写位）恢复，共享帧在 refcount≥2 时被重新映射
            // 为可写，父子进程获得同一物理帧的双写窗口，COW 语义整体击穿
            // （mm1.md MM1）。恢复本身失败必须告警：那会留下无解释缺页洞
            // （正是本回滚要防的事态，审计 B6），绝不静默。
            if core
                .pt
                .map(
                    vaddr,
                    PhysAddr::new(old_phys),
                    PageSize::Size4K,
                    readonly_flags(cow.flags),
                )
                .is_err()
            {
                klib::warn!(
                    "[cow] OOM rollback remap failed v={:#x} phys={:#x}; page stays faulting",
                    cow.vaddr,
                    old_phys
                );
            }
            return false;
        };
        let new_phys = frame.start_paddr();
        unsafe {
            core::ptr::copy_nonoverlapping(
                phys_to_virt(old_phys) as *const u8,
                phys_to_virt(new_phys) as *mut u8,
                4096,
            );
        }
        // 按完整权限（含可写）重映射为独立页。
        if core
            .pt
            .map(vaddr, PhysAddr::new(new_phys), PageSize::Size4K, cow.flags)
            .is_err()
        {
            // 罕见：映射失败，归还新帧，恢复原**只读**共享映射（同上：可写恢复
            // 会在 refcount≥2 时打开双写窗口，见 mm1.md MM1）。恢复失败告警
            // 同 B6——静默即无解释缺页洞。
            deallocate_frame(frame);
            if core
                .pt
                .map(
                    vaddr,
                    PhysAddr::new(old_phys),
                    PageSize::Size4K,
                    readonly_flags(cow.flags),
                )
                .is_err()
            {
                klib::warn!(
                    "[cow] rollback remap failed v={:#x} phys={:#x}; page stays faulting",
                    cow.vaddr,
                    old_phys
                );
            }
            return false;
        }
        // 释放对旧共享帧的引用（可能仍有其它地址空间引用，由 refcount 决定是否归还）。
        deallocate_frame(PhysFrame::from_paddr_raw(old_phys));
        // 本页此后归本地址空间私有，移出 COW 记账。
        self.cow_pages.lock().remove(idx);
        true
    }

    /// 写时复制（COW）派生一个**共享用户区**的子地址空间（M5）。
    ///
    /// 这是 ADR-003 纯 `spawn` 的补充能力：当需要"从父地址空间派生新进程用户区"
    /// 时，不做深拷贝（不复制每个物理帧），而是**浅拷贝页表、共享同一批物理
    /// 数据帧**并把双方对应 PTE 改为只读、记录 COW 记账。任一方后续写某页会
    /// 触发 #PF → [`cow_fault`] 按需复制该页，从而规避"复制父地址空间"的开销
    /// （ADR-003 路线下纯 spawn 本就深拷贝/独立建，COW 提供高效共享变体）。
    ///
    /// - 父、子各自持有**独立页表树**（中间页表页私有，unmap 互不干扰）；
    /// - 仅 **4KB 叶数据帧**被共享，引用计数在 [`crate::frame_allocator`] 统一管理，
    ///   保证任一方解映射不会令另一方悬空；
    /// - 调用后父进程对应用户页变为只读（后续写由父侧 COW 复制）。
    /// 公开互操作入口（ADR-035 D4 内部自锁）。
    ///
    /// COW 派生需读父页表真值 + 改父 PTE 为只读 + 读三集合 —— 整个派生过程在
    /// 父 `core` 粗锁临界区内完成，防止派生期间父侧并发 mmap/brk/munmap 使
    /// "收集叶页 → 改只读"的两段式失去一致性。子对象 `child` 是新建未共享
    /// 对象，构造期间经其自身 `child.core` 锁访问（与父锁互不冲突）。
    pub fn clone_cow(&self) -> Result<UserAddressSpace<PT>, PT::Error> {
        let mut core = self.core.lock();
        // 1. 收集父所有已映射用户叶页 (vaddr, phys, 完整 flags)。
        //
        // 审计 #8：**排除 DeviceMmap**——设备物理帧不是 RAM，COW 化它意味着
        // frame_incref(设备地址)=帧元数据野写、写故障触发真实设备寄存器读
        // 副作用、拷贝出的 RAM 帧因 destroy 的 kind 豁免永不归还（确定性
        // 泄漏）。设备窗口随进程语义本就应只读共享/随进程消亡。
        // 阶段二：**同排 DmaBuffer**——DMA 缓冲是驱动私有、随进程消亡的物理
        // RAM 帧（不可缓存设备缓冲），COW 共享给子进程会使父侧变只读打断
        // 驱动写音频，且语义上不该让 fork 出的进程共享某驱动的 DMA 缓冲。
        // 审计 B5：**固定 4K 步进**而非按声明粒度——大页拆分（KA3）后同一
        // 区域可混有 2M 叶与 4K 叶，按声明粒度步进会跳过区内的 4K 页令
        // fork 后父子静默分歧；逐 4K translate 对任意叶粒度都取到正确帧。
        const COW_STEP: u64 = PageSize::Size4K.bytes();
        let mut shares: Vec<(u64, u64, PageFlags)> = Vec::new();
        {
            let areas = self.areas.lock();
            for a in areas.iter() {
                if matches!(
                    a.kind,
                    UserAreaKind::DeviceMmap | UserAreaKind::DmaBuffer { .. }
                ) {
                    continue;
                }
                let mut v = a.start.as_u64();
                while v < a.end.as_u64() {
                    if let Some(phys) = core.pt.translate(VirtAddr::new(v)) {
                        shares.push((v, phys.as_u64(), a.flags));
                    }
                    v += COW_STEP;
                }
            }
        }
        // 1b. 诊断/防御：同一 vaddr 只能出现一次。
        //
        // 为何需要：`shares` 由「遍历 areas，对每个可 translate 的页 push」得到。
        // 若两个 area 在虚拟地址上**重叠**且都覆盖 v，v 会被 push 两次；
        // 第二次迭代时子页表已有该页 → `map` 返回 AlreadyExists，整个 clone 失败，
        // 且回滚也会二次 unmap 而失败（实测 v=0x7ffefffff000，栈顶页）。
        // 这里显式检测并去重（保留首个），使 clone 对重叠 area 免疫——
        // 地址空间布局的合法性应由登记处把关，clone 不应因此崩掉。
        {
            let before = shares.len();
            let mut seen: Vec<u64> = Vec::with_capacity(before);
            shares.retain(|(v, _, _)| {
                if seen.contains(v) {
                    false
                } else {
                    seen.push(*v);
                    true
                }
            });
            if shares.len() != before {
                klib::warn!(
                    "[cow] clone: {}/{} pages were duplicated by overlapping areas; deduped",
                    before - shares.len(),
                    before
                );
            }
        }
        // 2. 新建子地址空间（继承内核半区，用户区空），复制布局状态。
        //    child 尚未共享：直接经其 core 锁读写；next_mmap/heap_break 取父
        //    锁内一致快照（两游标已在 core 中，同一临界区读到一致值）。
        let child = UserAddressSpace::<PT>::new()?;
        {
            let mut ccore = child.core.lock();
            ccore.next_mmap = core.next_mmap;
            ccore.heap_break = core.heap_break;
        }
        *child.areas.lock() = self.areas.lock().clone();
        // 3. 逐页 COW：父改只读 + 子映射共享帧只读 + 共享帧 incref + 双方记账。
        //    失败回滚纪律（mm1.md MM3）：父页一旦被 unmap，任何后续失败都必须
        //    先恢复父页映射再上抛——否则父地址空间留下无解释的缺页洞（静默
        //    损坏）。子半成品由 Drop 统一回收，无需在此手工清理。
        let mut child_cow = Vec::new();
        for (v, phys, flags) in shares {
            let ro = readonly_flags(flags);
            // 父 PTE 改只读（unmap 清 TLB + 重建只读，保留共享物理帧）。
            //
            // R7 修复（2026-09-19）：原实现此处 `continue`——**静默跳过该页**。
            // 后果与另外两条失败路径（下方 map 失败）不对称：那一页父侧仍是原
            // 可写映射，子侧**没有任何映射**，且无 incref、无 CowPage 记账——
            // 父子在这段地址空间**静默分歧**（子访问即未映射 #PF → 被当作非法
            // 访问终止）。更隐蔽的是它**不返回错误**：调用方拿不到任何信号，
            // 派生出的是一个看似成功、实则残缺的子进程。
            //
            // 按本项目「失败必须可见」（S34 / degradation.md）与 MM3 的既有纪律
            // （任何失败都不得留下无解释缺页洞），此处与另外两条路径对齐：
            // 父页**未被 unmap 改动**（unmap 失败即 PTE 原样），故无需回滚；
            // 直接上抛——子半成品由 Drop 统一回收（destroy 按已记账的 CowPage
            // 归还 incref 份额，与失败前状态天然对称），父空间完整无损。
            if let Err(e) = core.pt.unmap(VirtAddr::new(v)) {
                klib::warn!(
                    "[cow] clone abort: parent unmap failed v={:#x} phys={:#x}: {:?}",
                    v,
                    phys,
                    e
                );
                return Err(e);
            }
            if let Err(e) = core.pt.map(VirtAddr::new(v), PhysAddr::new(phys), PageSize::Size4K, ro)
            {
                // 父只读重建失败：恢复父页原映射（原权限），保持父空间完整。
                // 恢复失败必须告警（B6：静默即无解释缺页洞）。
                klib::warn!(
                    "[cow] clone abort at PARENT read-only remap v={:#x} phys={:#x}: {:?}",
                    v,
                    phys,
                    e
                );
                if core
                    .pt
                    .map(VirtAddr::new(v), PhysAddr::new(phys), PageSize::Size4K, flags)
                    .is_err()
                {
                    klib::warn!(
                        "[cow] clone rollback remap failed v={:#x} phys={:#x}; page stays faulting",
                        v,
                        phys
                    );
                }
                return Err(e);
            }
            {
                // 子映射共享帧只读（child 独立 core 锁）。
                let mut ccore = child.core.lock();
                if let Err(e) = ccore
                    .pt
                    .map(VirtAddr::new(v), PhysAddr::new(phys), PageSize::Size4K, ro)
                {
                    klib::warn!(
                        "[cow] clone abort at CHILD shared remap v={:#x} phys={:#x}: {:?}",
                        v,
                        phys,
                        e
                    );
                    // 子映射失败：撤销本页的 COW 改动——恢复父页原映射（原权限），
                    // 引用计数未增无需回退，父空间不留洞。恢复失败告警（B6 同款）。
                    if core
                        .pt
                        .map(VirtAddr::new(v), PhysAddr::new(phys), PageSize::Size4K, flags)
                        .is_err()
                    {
                        klib::warn!(
                            "[cow] clone rollback remap failed v={:#x} phys={:#x}; page stays faulting",
                            v,
                            phys
                        );
                    }
                    return Err(e);
                }
            }
            // 共享帧引用计数 +1（父 + 子各持一份引用）。
            crate::frame_allocator::frame_incref(phys);
            let cow = CowPage {
                vaddr: v,
                phys,
                flags,
            };
            self.cow_pages.lock().push(cow);
            child_cow.push(cow);
        }
        *child.cow_pages.lock() = child_cow;
        // 共享内存映射区：子地址空间独立页表，需重新映射同一批物理帧。
        // IA1（ADR-019）：子进程的每条继承映射都是一个**新的存活引用**——
        // 经所有权钩子为子列表中每个条目向对象表增记 refs（旧注释"不额外
        // 持有引用，保持简单"的决策已被审计推翻：它同时制造提前释放 UAF
        // 与永久泄漏两个方向的灾难）。
        //
        // 审计 R6-F1 时序修正：子 shm_maps 必须在重映射**全部成功后**才赋值。
        // 旧实现先整体克隆再逐条重映射，中途失败时被 Drop 的子空间会对已
        // 填充列表逐条发 release——acquire 零次 / release N 次，saturating_sub
        // 把 refs 压到 0，父进程仍存活的映射被提前回收（UAF/数据腐坏）。
        // 改为失败路径子表恒空：destroy 零释放，与未发生的 acquire 天然对称；
        // 已重映射的残余 PTE 随子页表顶层整体销毁，无需逐条清理。
        let inherited: alloc::vec::Vec<ShmMap> = self.shm_maps.lock().clone();
        {
            let mut ccore = child.core.lock();
            for m in inherited.iter() {
                let npages = ((m.end - m.vaddr) / 0x1000) as usize;
                for i in 0..npages {
                    let v = m.vaddr + (i as u64) * 0x1000;
                    if let Some(phys) = core.pt.translate(VirtAddr::new(v)) {
                        ccore.pt.map(
                            VirtAddr::new(v),
                            phys,
                            PageSize::Size4K,
                            PageFlags::empty().writable().user(),
                        )
                        .map_err(|e| {
                            // 失败必须可归因（S34）：`?` 会把 AlreadyExists 原样抛出，
                            // 而 clone_cow 的调用方只看到一个 errno，无从知道是哪一段
                            // 地址、哪个循环失败的。此处点名 vaddr/shm id/phys。
                            klib::warn!(
                                "[cow] shm remap failed v={:#x} phys={:#x} shm_id={} : {:?}",
                                v,
                                phys.as_u64(),
                                m.id,
                                e
                            );
                            e
                        })?;
                    }
                }
            }
        }
        *child.shm_maps.lock() = inherited.clone();
        let inherited_ids: alloc::vec::Vec<u64> =
            inherited.iter().map(|m| m.id).collect();
        shm_hooks_notify_acquired(&inherited_ids);
        // B1 全局承诺账：子空间继承的克隆布局一次性入账（fetch_add 前置校验
        // 与 check_area_quota 同构：超额回滚 + 上抛——fork 失败由 Drop 收拾，
        // 此时 child.committed_bytes 尚为 0，destroy 退账自然为 0，对偶平衡）。
        // 子空间存续期的后续 push 走自己的 check_area_quota（fetch_add）。
        let inherited_commit = child.used_commit_bytes();
        let old = GLOBAL_COMMIT_BYTES.fetch_add(inherited_commit, Ordering::Relaxed);
        if old.saturating_add(inherited_commit) > global_commit_budget_bytes() {
            GLOBAL_COMMIT_BYTES.fetch_sub(inherited_commit, Ordering::Relaxed);
            klib::warn!(
                "[user-space] fork rejected: inherited commit {:#x} exceeds global budget",
                inherited_commit
            );
            return Err(Error::NoSpace.into());
        }
        child
            .committed_bytes
            .store(inherited_commit, Ordering::Relaxed);
        Ok(child)
    }

    /// 释放某个按需分页区域已映射的物理页（供进程退出/区域删除时回收）。
    /// 仅回收当前已映射的页，未映射部分不动。
    /// 公开互操作入口（ADR-035 D4 内部自锁）：改 pt 结构 → 取 `core` 锁执行。
    pub fn unmap_area_pages(&self, area_idx: usize) {
        let mut core = self.core.lock();
        let areas = self.areas.lock();
        let Some(&area) = areas.get(area_idx) else {
            return;
        };
        // 设备 MMIO 区 / 文件页缓存区的帧都不归本地址空间，绝不回收。
        // （FileMmap 的帧由内核全局文件页表持有，跨进程共享。）
        if area.kind == UserAreaKind::DeviceMmap || area.kind == UserAreaKind::FileMmap {
            return;
        }
        drop(areas);
        let page = area.size.bytes();
        let mut v = area.start.as_u64();
        while v < area.end.as_u64() {
            if let Some(phys) = core.pt.translate(VirtAddr::new(v)) {
                if let Err(_) = core.pt.unmap(VirtAddr::new(v)) {
                    break;
                }
                deallocate_frame(PhysFrame::from_paddr_raw(phys.as_u64()));
            }
            v += page;
        }
    }

    /// 回收本地址空间占有的**全部物理资源**（进程退出 / 地址空间销毁时统一调用）。
    ///
    /// 覆盖三类资源：
    /// 1. **用户叶数据帧**：遍历 `areas`，对每个已映射页 `unmap` + `deallocate_frame`
    ///    （refcount 安全，COW 共享帧由帧引用计数决定是否真正归还）。`unmap` 会递归
    ///    释放已空的中间页表页（PD/PDPT/PT），故这些中间页一并回收；
    /// 2. **共享内存区**：仅清空对应 PTE（**不释放帧**——帧归 shm 对象所有，由对象
    ///    自身在最后一次 `shm_unmap` 时释放，此处若释放会破坏其它进程视图）；
    /// 3. **顶层页表页**：由 `new()` 分配、其它路径不回收的独立页，单独 `deallocate_frame`。
    ///
    /// 内核高半区顶层条目指向的是**跨地址空间共享**的内核页表，本地址空间只释放
    /// 顶层表页自身（帧），不触碰其指向的内核中间表，避免破坏其它进程内核映射。
    ///
    /// 幂等：`destroyed` 守卫避免 `Drop` 与显式 `destroy` 重复释放。
    /// 公开互操作入口（ADR-035 D4 内部自锁）。
    ///
    /// 整段回收（叶帧 + shm PTE 清理 + 顶层表页归还）在同一 `core` 临界区内
    /// 串行执行，避免与并发互操作交错读到半销毁状态。`destroyed` 守卫移入
    /// `core`：显式 `destroy` 与 `Drop` 都可能触发，靠锁内标志幂等。
    ///
    /// **A4 CR3 时序边界（PRE-2，注释成文、本步不做实现）**：`top == current_paddr`
    /// 的单 owner 判定在当前仍成立；当 T1-1/T1-3 组退出路径引入"等组内线程切下"
    /// 的跨核不变式后，`destroy` 还需在归还顶层表页前确认组内其它线程已切离
    /// 本页表——该跨核等待不在本阶段（结构改造）内实现，后续 T 任务落位。
    pub fn destroy(&self) {
        let mut core = self.core.lock();
        if core.destroyed {
            return;
        }
        core.destroyed = true;

        // 0. **跨核切离门（SMP 审计 S2）**。
        //
        // 为什么必须在第 1 步之前：第 1 步逐页 `unmap`，而 `unmap` 在中间页表页
        // 变空时会 `dealloc_frame` 它。该回收只看 `!kernel_half`（挡内核半区），
        // 对用户半区自己的中间页**无条件归还**——它没有任何"本表是否仍是某核
        // 活动 CR3 路径"的判定。第 3 步那个 `top == PT::current_paddr()` 只包住
        // **顶层页**，且 `current_paddr()` 读的是**本核** CR3。
        //
        // 危险方向是单向的：若**别的核**此刻 CR3 仍悬在本表上（跨核 kill 只远程
        // 置 Exit + 发 IPI，home 核到调度点前 CR3 不变），本表页一被归还就可能立刻
        // 被 buddy 复用，那个核接着执行内核代码即取指缺页 → #DF → 三重故障重启。
        //
        // 故先"回家"：把本核切到内核根表（使本核不再是持有者），再确认除本核外
        // 无人持有，然后才允许进入第 1 步。
        let top = core.pt.paddr();
        if PT::current_paddr() == top {
            // 本核正挂在该表上：必须离去（否则第 1 步会改自己正在走的页表）。
            if !PT::switch_to_kernel_root() {
                klib::warn!(
                    "[user-space] leaking table {:#x}: no kernel root snapshot to switch to",
                    top
                );
                return;
            }
        }
        let my_slot = PT::my_cpu_slot();
        let others = PT::other_holders_of(top, my_slot);
        if others != 0 {
            // 仍有别的核悬在本表上——**绝不归还任何页表页**。
            //
            // 如实泄漏而非静默冒险：泄漏一页页表内存是可恢复的资源损失，
            // 提前归还则是不可恢复的内存破坏（三重故障）。两害相权取其轻，
            // 且此处显式 warn，绝不静默（S20 失败模式优先 / S39 禁止虚荣）。
            klib::warn!(
                "[user-space] leaking table {:#x}: {} other core(s) still hold it in CR3",
                top,
                others as u64
            );
            return;
        }

        // 1. 用户区叶帧 + 中间页表页（unmap 递归释放已空中间层）。
        //    DeviceMmap 区例外：帧属设备，只清 PTE、绝不归还（与 shm 同纪律）。
        //
        //    DmaBuffer 区**单独处理**（S3）：它是 `allocate_frames(order)` 取得的
        //    单个连续块，必须按**同一个 order 整块**归还。走下面的通用逐页路径会
        //    踩与 `munmap_dma` 相同的两个坑——非基址页按 order 0 归还破坏 buddy
        //    记账（多还帧），且尾页泄漏。
        let areas = self.areas.lock().clone();
        for a in areas.iter() {
            if let UserAreaKind::DmaBuffer { order } = a.kind {
                let mut base_phys: Option<u64> = None;
                let mut v = a.start.as_u64();
                while v < a.end.as_u64() {
                    if let Some(phys) = core.pt.translate(VirtAddr::new(v)) {
                        let _ = core.pt.unmap(VirtAddr::new(v));
                        if base_phys.is_none() {
                            base_phys = Some(phys.as_u64());
                        }
                    }
                    v += PageSize::Size4K.bytes();
                }
                if let Some(base) = base_phys {
                    let base = base & !((1u64 << (12 + order)) - 1);
                    deallocate_frame(PhysFrame::from_paddr_raw(base));
                }
                continue;
            }
            let page = a.size.bytes();
            let mut v = a.start.as_u64();
            while v < a.end.as_u64() {
                if let Some(phys) = core.pt.translate(VirtAddr::new(v)) {
                    let _ = core.pt.unmap(VirtAddr::new(v));
                    if a.kind != UserAreaKind::DeviceMmap && a.kind != UserAreaKind::FileMmap {
                        deallocate_frame(PhysFrame::from_paddr_raw(phys.as_u64()));
                    }
                }
                v += page;
            }
        }

        // 2. 共享内存区：仅清 PTE，不释放帧（帧归 shm 对象）。IA1（ADR-019）：
        //    每条被销毁的映射经所有权钩子递减一个引用——否则任一进程不显式
        //    unmap 即退出，对象 refs 永不归零，帧与条目永久滞留（泄漏半边）。
        let shms = self.shm_maps.lock().clone();
        for m in shms.iter() {
            let mut v = m.vaddr;
            while v < m.end {
                let _ = core.pt.unmap(VirtAddr::new(v));
                v += 0x1000;
            }
        }
        let released_ids: alloc::vec::Vec<u64> = shms.iter().map(|m| m.id).collect();
        drop(shms);
        self.shm_maps.lock().clear();
        shm_hooks_notify_released(&released_ids);

        // 3. 顶层页表页自身。MD4：本地址空间恰为活动 CR3 时不再保守泄漏——
        //    先经架构快照切回内核根页表（回家表与本表高半区映射一致，切换对
        //    运行中的内核代码透明），随后顶层表页即可安全归还；架构未提供
        //    快照（理论不可达：kmain 必先快照）时保留旧的保守路径并显式 warn，
        //    绝不静默。
        // 走到这里时第 0 步已保证：本核不在本表上，且无别的核持有本表。
        // 故顶层页可无条件归还——原先那个 `top == current_paddr()` 的本核判定
        // 已被第 0 步的跨核门完全覆盖（前者只是后者的单核特例）。
        deallocate_frame(PhysFrame::from_paddr_raw(top));

        // 4. B1 全局承诺账退账：按 `committed_bytes`（本空间累计登记额）全额
        //    退还。与 check_area_quota / fork 入账严格对偶（S20 对偶面唯一）：
        //    存续期区域缩减不退账（承诺不收回，账面保守），销毁时一次清零——
        //    无泄漏、无虚低。fetch_sub 无条件执行：committed_bytes=0 时减 0
        //    是 no-op，恒等安全。
        let committed = self.committed_bytes.swap(0, Ordering::Relaxed);
        if committed > 0 {
            GLOBAL_COMMIT_BYTES.fetch_sub(committed, Ordering::Relaxed);
        }
    }

    /// 解映射并释放虚拟区间 `[lo, hi)` 内**已补页**的物理页（未映射的页跳过）。
    ///
    /// 供 `brk` 收缩等场景回收已映射内存。`lo`/`hi` 须页对齐。
    /// 步进大小取自覆盖该区间的区域页大小（缺省 4KB）。
    /// `unmap_range` 的锁内实现（`_locked` 私有体）。调用方（brk 收缩）已持有
    /// `core` 粗锁；本体经 `core` 解映射（同临界区，禁止再取公开包装）。页大小
    /// 取自覆盖区间的区域声明（areas 自身锁），缺省 4KB。
    fn unmap_range_locked(&self, core: &mut AddrCore<PT>, lo: u64, hi: u64) {
        if lo >= hi {
            return;
        }
        let page = self
            .areas
            .lock()
            .iter()
            .find_map(|a| {
                if lo >= a.start.as_u64() && hi <= a.end.as_u64() {
                    Some(a.size.bytes())
                } else {
                    None
                }
            })
            .unwrap_or(4096);
        let mut v = lo;
        while v < hi {
            if let Some(phys) = core.pt.translate(VirtAddr::new(v)) {
                if core.pt.unmap(VirtAddr::new(v)).is_ok() {
                    deallocate_frame(PhysFrame::from_paddr_raw(phys.as_u64()));
                }
            }
            v += page;
        }
    }

    /// 检查虚拟区间 `[start, end)` 是否与任何已声明区域重叠。
    fn overlaps(&self, start: u64, end: u64) -> bool {
        self.areas.lock().iter().any(|a| {
            let as_ = a.start.as_u64();
            let ae = a.end.as_u64();
            !(end <= as_ || start >= ae) // 区间相交
        })
    }

    /// `mmap` 雏形：在用户半区分配一块**预留（按需分页）**虚拟地址区间。
    ///
    /// 返回区间起始地址（页对齐）。仅在地址空间中保留（present=0），
    /// 访问时由 `handle_page_fault` 补页。`size` 向上取整到页。
    ///
    /// 采用**确定性线性扫描**（非翻倍步进）：收集所有已声明区域，排序后从
    /// `next_mmap` 起逐个空隙寻找能容纳 `size` 的区间。这样保证**穷尽**——
    /// 只要存在足够大的空隙就一定能找到，不会像翻倍步进那样跳过大段空闲区间
    /// 而误报"no free mmap region"。扫描区间数即已声明区域数，规模很小（远小于
    /// 虚拟页数），不会退化死循环。
    /// 公开互操作入口（ADR-035 D4 内部自锁）。
    ///
    /// 空闲区间扫描以 `core.next_mmap` 为起点、与并发写者（同锁）互斥，故先取
    /// `core` 锁；记账走 `reserve_user_with_kind`（纯 areas 写，不重入 core）。
    pub fn mmap_user(&self, size: u64, flags: PageFlags) -> Result<u64, PT::Error> {
        let size = align_up_checked(size, 4096).ok_or(Error::InvalidParam)?;
        if size == 0 {
            return Err(Error::InvalidParam.into());
        }
        let mut core = self.core.lock();
        // 把扫描起点（游标）传入；find_free_region 本身只读 areas/shm 集合（不重入 core）。
        let gap_start = self.find_free_region(core.next_mmap, size).ok_or(Error::NoSpace)?;
        let end = gap_start + size;
        self.reserve_user_with_kind(
            VirtAddr::new(gap_start),
            VirtAddr::new(end),
            PageSize::Size4K,
            flags,
            UserAreaKind::AnonymousMmap,
        )?;
        core.next_mmap = end;
        Ok(gap_start)
    }

    /// 单地址空间**区域总量**软配额（B1 改造：原 64MiB 编译期硬常量的活形态）。
    ///
    /// 预算体系（Linux 同构，S17 默认值理由成文）：
    /// - **全局承诺预算** = 物理内存的一半（按需分页下"预留"即 OOM 承诺，
    ///   全系统承诺不得超半数物理内存——overcommit_ratio 50% 同构）；
    /// - **单地址空间软上限** = 全局预算的一半（防单进程默认独占全局预算；
    ///   原 64MiB 恰是 -m 128MiB 参考平台上的该值，语义连续）。
    /// 两级都随物理内存比例化——机器内存翻倍，配额自动翻倍，绝不写死。
    fn per_space_quota_bytes() -> u64 {
        global_commit_budget_bytes() / 2
    }

    /// 单空间软上限的公开只读查询（测试/遥测用；语义见 `per_space_quota_bytes`）。
    pub fn per_space_quota_public_bytes() -> u64 {
        Self::per_space_quota_bytes()
    }

    /// 配额校验**并登记承诺**：`extra` 为本次拟新增的区域字节量。
    ///
    /// 双层判定（B1/B5 定案，owner 裁决）：
    /// 1. **本空间软上限**：`本空间累计承诺 + extra > per_space_quota_bytes()`
    ///    → NoSpace（防单进程默认独占，比例化）；
    /// 2. **全局承诺账**：`extra + 全局已承诺 > 全局预算` → NoSpace（Linux
    ///    overcommit_memory=2 的请求点确定性拒绝同构）。
    ///
    /// **check-and-commit 合一**（S13 单点）：校验通过即 `fetch_add` 进全局账
    /// 并累加进本空间 `committed_bytes`。调用方语义天然对齐——每处
    /// `check_area_quota(n)` 的 n 就是「本次新增承诺」；check 通过后调用方自身
    /// 后续失败（映射失败等）不回滚承诺，账面虚高至空间销毁——**虚高即保守**，
    /// 按需分页下区域随时可能被触写，提前收回承诺是自欺（S17 如实记录）。
    /// 区域缩减（brk 收缩/munmap）同理不退账——承诺到生命周期结束释放。
    ///
    /// 精确性保证（S20 对偶面唯一）：全局账与 `committed_bytes` 严格同步增减，
    /// 空间销毁时按 `committed_bytes` 全额退账——**账面无泄漏、无虚低**；
    /// 存续期虚高是设计内保守，随空间销毁精确清零。
    ///
    /// `pub`：loader 在 `collect_frames`（物理帧分配）**之前**调用本方法做
    /// 配额预检——超配额段必须在此处以 NoSpace 确定性拒绝，绝不能先分配
    /// 物理帧再于 map_user 里拒（否则拒绝码随物理内存多寡漂移，见
    /// docs/adr/032 同期修复；S31 确定性轴）。
    pub fn check_area_quota(&self, extra: u64) -> Result<(), PT::Error> {
        let committed = self.committed_bytes.load(Ordering::Relaxed);
        // 1. 本空间软上限（比例化，防单进程默认独占）。
        if committed.saturating_add(extra) > Self::per_space_quota_bytes() {
            return Err(Error::NoSpace.into());
        }
        // 2. 全局承诺账（请求点确定性拒绝）。
        //
        // **fetch_add 前置校验 + 超额回滚**（非 load/store——load 后 store 会
        // 覆盖并发加账，经典 lost update）：fetch_add 后复验，超额则 fetch_sub
        // 回滚并拒绝。并发窗口内可能轻微超卖（多核同时通过旧读数）——Linux
        // mmap 同样无全局锁，超卖有界（≤并发核数×单请求），账面偏保守可接受
        //（S17 成文）。fetch_add 返回**旧值**：本请求通过时全局账 = old + extra。
        let old = GLOBAL_COMMIT_BYTES.fetch_add(extra, Ordering::Relaxed);
        if old.saturating_add(extra) > global_commit_budget_bytes() {
            GLOBAL_COMMIT_BYTES.fetch_sub(extra, Ordering::Relaxed);
            return Err(Error::NoSpace.into());
        }
        // 登记本空间累计值（与全局账严格对偶，destroy 按此全额退账）。
        self.committed_bytes
            .store(committed.saturating_add(extra), Ordering::Relaxed);
        Ok(())
    }

    /// 本空间当前承诺字节数 = areas 区间长度和 + shm_maps 区间长度和。
    ///
    /// 占用共享内存同样计入（共享内存占用页表页与 OOM 承诺，历史口径保留）。
    /// 锁序：areas → shm_maps，与 brk 的 heap_clashes 检查一致（S21）。
    fn used_commit_bytes(&self) -> u64 {
        let areas = self.areas.lock();
        let shms = self.shm_maps.lock();
        let area_bytes: u64 = areas
            .iter()
            .map(|a| a.end.as_u64() - a.start.as_u64())
            .sum();
        let shm_bytes: u64 = shms.iter().map(|m| m.end - m.vaddr).sum();
        area_bytes + shm_bytes
    }

    /// 把设备物理区间 `[phys, phys+size)` 真实映射到用户半区（K2 完全体，
    /// kernel1.md：UIO claim 的映射半程）。
    /// - `phys` 必须 4KiB 对齐，`size` 非零（向上取整到页）。
    /// - **B5 统一账**：原独立 16MiB 单类上限已废除——设备映射的字节承诺与
    ///   其他区域同账（reserve_user_with_kind → check_area_quota → 全局承诺
    ///   账，S15 单一真值源）；拒绝点=请求点（NoSpace，确定性不变）。
    /// - 页以 `writable + user + device_memory`（不可缓存，PCD）映射——设备
    ///   寄存器读有副作用，绝不允许缓存/投机语义介入。
    /// - 区域登记为 [`UserAreaKind::DeviceMmap`]：进程退出销毁时**只清 PTE、
    ///   不归还帧**（帧属设备，非本地址空间）。
    /// - 中途任一页映射失败即整体回滚（已映射页清 PTE 不还帧 + 撤销区域
    ///   记账），如实上抛首个错误。
    /// 公开互操作入口（ADR-035 D4 内部自锁）。
    ///
    /// 真实映射改 pt 结构 → 取 `core` 锁全程；空闲扫描传游标入 `find_free_region`
    /// （不重入 core），记账走 `reserve_user_with_kind`。保持原语义：本路径**不**
    /// 推进 mmap 游标（DeviceMmap 记账入 areas，后续扫描靠区域声明避让即可）。
    /// `mmap_user_with_frames`：把**调用方提供的物理帧**映射进一段新的 mmap 区域。
    ///
    /// 用途：文件映射（`.so` 装载）——调用方读文件填好帧后交进来。
    /// 区域种类取 `AnonymousMmap`：帧**归本地址空间所有**；`unmap_area_pages`
    /// 除 `DeviceMmap` 外都会 `unmap + deallocate_frame`（见本文件 1389 行），
    /// 故 munmap / 进程退出会真正归还帧，不会泄漏。
    ///
    /// 形状照抄 [`Self::map_mmio_user`]（挑区间 → 记账 → 逐页真实映射 → 失败回滚+撤账）。
    pub fn mmap_user_with_frames(
        &self,
        size: u64,
        flags: PageFlags,
        frames: &[u64],
    ) -> Result<u64, PT::Error> {
        const PAGE: u64 = 4096;
        if size == 0 {
            return Err(Error::InvalidParam.into());
        }
        let len = align_up_checked(size, PAGE).ok_or(Error::InvalidParam)?;
        let npages = (len / PAGE) as usize;
        if frames.len() < npages {
            return Err(Error::InvalidParam.into());
        }
        let uflags = flags.user();
        let mut core = self.core.lock();
        let va = self.find_free_region(core.next_mmap, len).ok_or(Error::NoSpace)?;
        self.reserve_user_with_kind(
            VirtAddr::new(va),
            VirtAddr::new(va + len),
            PageSize::Size4K,
            uflags,
            UserAreaKind::FileMmap,
        )?;
        for i in 0..npages {
            if let Err(e) = core.pt.map(
                VirtAddr::new(va + (i as u64) * PAGE),
                PhysAddr::new(frames[i]),
                PageSize::Size4K,
                uflags,
            ) {
                for j in 0..i {
                    let _ = core.pt.unmap(VirtAddr::new(va + (j as u64) * PAGE));
                }
                self.areas.lock().retain(|a| a.start.as_u64() != va);
                return Err(e);
            }
        }
        core.next_mmap = va + len;
        Ok(va)
    }

    /// `mmap_file_fixed`：在**调用方指定的虚拟地址**上映射文件页（A2-1）。
    ///
    /// 为什么需要它：装载器要求所有段保持**相对偏移**（同一连续块），
    /// 而 [`Self::mmap_user_with_frames`] 由内核挑地址，做不到。
    ///
    /// 拒绝语义（一次性说清）：
    /// - `va` 未 4KiB 对齐 / `size == 0` → InvalidParam
    /// - `va` 落在用户半区之外 → OutOfRange（由 reserve 内校验）
    /// - 与已有区域重叠 → NoSpace（**绝不静默覆盖**，覆盖会踩掉别人的映射）
    pub fn mmap_file_fixed(
        &self,
        va: u64,
        size: u64,
        flags: PageFlags,
        frames: &[u64],
    ) -> Result<u64, PT::Error> {
        const PAGE: u64 = 4096;
        if size == 0 || va % PAGE != 0 {
            return Err(Error::InvalidParam.into());
        }
        let len = align_up_checked(size, PAGE).ok_or(Error::InvalidParam)?;
        let npages = (len / PAGE) as usize;
        if frames.len() < npages {
            return Err(Error::InvalidParam.into());
        }
        let uflags = flags.user();
        let mut core = self.core.lock();
        if self.overlaps(va, va + len) {
            return Err(Error::NoSpace.into());
        }
        self.reserve_user_with_kind(
            VirtAddr::new(va),
            VirtAddr::new(va + len),
            PageSize::Size4K,
            uflags,
            UserAreaKind::FileMmap,
        )?;
        for i in 0..npages {
            if let Err(e) = core.pt.map(
                VirtAddr::new(va + (i as u64) * PAGE),
                PhysAddr::new(frames[i]),
                PageSize::Size4K,
                uflags,
            ) {
                for j in 0..i {
                    let _ = core.pt.unmap(VirtAddr::new(va + (j as u64) * PAGE));
                }
                self.areas.lock().retain(|a| a.start.as_u64() != va);
                return Err(e);
            }
        }
        Ok(va)
    }

    /// `mmap_user_fixed`：在**调用方指定地址**预留一段匿名按需分页区（A2-α）。
    ///
    /// 为什么需要：装载器要求所有段保持相对偏移（同一连续布局），而
    /// [`Self::mmap_user`] 由内核挑址；可写段又**不能**走文件映射（那是共享页），
    /// 所以必须有「固定位置的匿名可写空间」。
    ///
    /// 语义：只**记账**（present=0），页由 `handle_page_fault` 按需补——
    /// 与 `mmap_user` 一致，只是地址由调用方给定。
    ///
    /// 拒绝：未对齐 / `size == 0` → InvalidParam；与已有区域相交 → **NoSpace（绝不覆盖）**。
    pub fn mmap_user_fixed(&self, va: u64, size: u64, flags: PageFlags) -> Result<u64, PT::Error> {
        const PAGE: u64 = 4096;
        if size == 0 || va % PAGE != 0 {
            return Err(Error::InvalidParam.into());
        }
        let len = align_up_checked(size, PAGE).ok_or(Error::InvalidParam)?;
        let uflags = flags.user();
        if self.overlaps(va, va + len) {
            return Err(Error::NoSpace.into());
        }
        self.reserve_user_with_kind(
            VirtAddr::new(va),
            VirtAddr::new(va + len),
            PageSize::Size4K,
            uflags,
            UserAreaKind::AnonymousMmap,
        )?;
        Ok(va)
    }

    pub fn map_mmio_user(&self, phys: u64, size: u64) -> Result<u64, PT::Error> {
        const PAGE: u64 = 4096;
        if size == 0 || phys % PAGE != 0 {
            return Err(Error::InvalidParam.into());
        }
        // B4：size 用户可控，对齐前先 checked——溢出如实拒绝而非回绕。
        let len = align_up_checked(size, PAGE).ok_or(Error::InvalidParam)?;
        // B5：设备映射承诺与其他区域同账——本路径不再设独立单类上限，
        // 统一由 reserve_user_with_kind 内的 check_area_quota（全局承诺账）
        // 请求点拒绝。
        // 物理端溢出防护（u64 回绕即非法请求）。
        if phys.checked_add(len).is_none() {
            return Err(Error::InvalidParam.into());
        }
        let mut core = self.core.lock();
        let va = self.find_free_region(core.next_mmap, len).ok_or(Error::NoSpace)?;
        let flags = PageFlags::empty().writable().user().device_memory();
        self.reserve_user_with_kind(
            VirtAddr::new(va),
            VirtAddr::new(va + len),
            PageSize::Size4K,
            flags,
            UserAreaKind::DeviceMmap,
        )?;
        // 逐页真实映射；失败回滚已映射部分（只 unmap，不还帧），撤销记账。
        let npages = (len / PAGE) as usize;
        for i in 0..npages {
            if let Err(e) = core.pt.map(
                VirtAddr::new(va + (i as u64) * PAGE),
                PhysAddr::new(phys + (i as u64) * PAGE),
                PageSize::Size4K,
                flags,
            ) {
                for j in 0..i {
                    let _ = core.pt.unmap(VirtAddr::new(va + (j as u64) * PAGE));
                }
                self.areas.lock().retain(|a| a.start.as_u64() != va);
                return Err(e);
            }
        }
        Ok(va)
    }

    /// 用户态驱动 DMA 一致性缓冲分配（阶段二）。
    ///
    /// 分配 bytes 字节物理连续 RAM（allocate_frames，向上取整到 2 的幂页数），真实
    /// 映射进本用户半区并以不可缓存(PCD, device_memory)呈现——CPU 写直达 RAM、对总线
    /// DMA 可见，即 x86 dma_alloc_coherent 的一致性语义（无 IOMMU 下由 PCD 承担
    /// cache-coherent）。页真实映射并登记为 UserAreaKind::DmaBuffer：帧归本地址空间
    /// 所有，进程退出 destroy()/unmap_area_pages 时 unmap + deallocate_frame 自动回收
    /// （与 DeviceMmap 的 帧属设备不归还 相反）。
    ///
    /// 返回 (user_vaddr, base_phys)：驱动经 vaddr 填充缓冲、把 base_phys 编程进其
    /// 认领设备的 DMA 描述符。
    ///
    /// 失败如实：bytes==0/超上限 → InvalidParam；帧分配失败 → OutOfMemory；虚拟区/
    /// 额度不足 → NoSpace；中途页映射失败整体回滚并归还已分配帧。
    pub fn alloc_dma_user(&self, bytes: u64) -> Result<(u64, u64), PT::Error> {
        const PAGE: u64 = 4096;
        const MAX_DMA_BUF_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB，同窗口级上限
        if bytes == 0 || bytes > MAX_DMA_BUF_BYTES {
            return Err(Error::InvalidParam.into());
        }
        let len = align_up_checked(bytes, PAGE).ok_or(Error::InvalidParam)?;
        let npages = (len / PAGE) as usize;
        // 需 2^order 页覆盖 npages：最小满足 order。
        let order = (usize::BITS as usize) - ((npages - 1).leading_zeros() as usize);
        // 物理连续分配：失败 = 无足够连续物理帧，如实 OutOfMemory。
        let frame = crate::allocate_frames(order).ok_or(Error::OutOfMemory)?;
        let phys = frame.start_paddr();
        if phys.checked_add(len).is_none() {
            crate::deallocate_frame(frame);
            return Err(Error::InvalidParam.into());
        }
        let mut core = self.core.lock();
        let va = self.find_free_region(core.next_mmap, len).ok_or_else(|| {
            crate::deallocate_frame(frame);
            Error::NoSpace
        })?;
        let flags = PageFlags::empty().writable().user().device_memory();
        if let Err(e) = self.reserve_user_with_kind(
            VirtAddr::new(va),
            VirtAddr::new(va + len),
            PageSize::Size4K,
            flags,
            UserAreaKind::DmaBuffer { order },
        ) {
            crate::deallocate_frame(frame);
            return Err(e);
        }
        // 逐页真实映射；失败回滚已映射页(unmap+还帧)+撤销记账+还整块。
        for i in 0..npages {
            if let Err(e) = core.pt.map(
                VirtAddr::new(va + (i as u64) * PAGE),
                PhysAddr::new(phys + (i as u64) * PAGE),
                PageSize::Size4K,
                flags,
            ) {
                for j in 0..i {
                    let _ = core.pt.unmap(VirtAddr::new(va + (j as u64) * PAGE));
                }
                self.areas.lock().retain(|a| a.start.as_u64() != va);
                crate::deallocate_frame(frame);
                return Err(e);
            }
        }
        // 以**页表翻译真值**作为返回物理地址：DMA 描述符必须指向 CPU 实际
        // 访问的那片物理内存。若此处与连续帧假设不一致，返回假设值会让设备
        // 访问到完全不同的物理页（症状：设备读到代码页/读到 0）。
        let effective = core
            .pt
            .translate(VirtAddr::new(va))
            .map(|p| p.as_u64())
            .unwrap_or(phys);
        Ok((va, effective))
    }

    /// 释放一整块 DMA 一致性缓冲（阶段二 alloc_dma_user 的逆操作）。
    ///
    /// vaddr 必须是先前 alloc_dma_user 返回的缓冲起始地址：验证其落在某块
    /// UserAreaKind::DmaBuffer 区的起始且该区完整覆盖，逐页 unmap + deallocate_frame
    /// 还帧，移除区域记账并回退 mmap 游标。非 DmaBuffer 区/非整块起点 → NotFound/
    /// InvalidParam 如实拒绝（不误伤其它映射）。
    pub fn munmap_dma(&self, vaddr: u64) -> Result<(), PT::Error> {
        const PAGE: u64 = 4096;
        if vaddr % PAGE != 0 || vaddr < USER_BASE || vaddr >= USER_TOP {
            return Err(Error::InvalidParam.into());
        }
        let mut core = self.core.lock();
        let (area_idx, area) = {
            let areas = self.areas.lock();
            let Some((idx, area)) = areas.iter().copied().enumerate().find(|(_, a)| {
                matches!(a.kind, UserAreaKind::DmaBuffer { .. }) && a.start.as_u64() == vaddr
            }) else {
                return Err(Error::NotFound.into());
            };
            (idx, area)
        };
        // S3：取回**分配时的阶数**，整块归还。
        //
        // 该缓冲由 `allocate_frames(order)` 取得一个 `2^order` 页的连续块。
        // 归还必须是**同一个 order 的整块**：
        //
        // - 逐页 `deallocate_frame` 是错的——非基址页根本不属于 order 0，
        //   buddy 会按错误的阶数记账并合并（实测**多还** 2 帧，即释放了从未
        //   分配出去的帧，等价于把别人的内存标记为空闲）；
        // - `npages` 非 2 的幂时（如 3 页 → order=2 覆盖 4 页），逐页只还 3 页，
        //   尾页永久泄漏。
        //
        // 阶数随区域记账保存，故此处无需重算——"怎么借的就怎么还"是结构性保证。
        let UserAreaKind::DmaBuffer { order } = area.kind else {
            // 不可达：上面按 DmaBuffer 筛选过。显式 panic 而非静默继续，
            // 避免将来筛选条件改动后悄悄退化成错误的释放路径。
            panic!("munmap_dma area is not a DmaBuffer");
        };
        let end = area.end.as_u64();
        let mut base_phys: Option<u64> = None;
        let mut v = vaddr;
        while v < end {
            if let Some(phys) = core.pt.translate(VirtAddr::new(v)) {
                let _ = core.pt.unmap(VirtAddr::new(v));
                if base_phys.is_none() {
                    base_phys = Some(phys.as_u64());
                }
            }
            v += PAGE;
        }
        // 整块归还：物理基址 + 分配时的 order。
        if let Some(base) = base_phys {
            // 复位位必须与分配一致——`allocate_frames` 返回的就是块基址。
            let base = base & !((1u64 << (12 + order)) - 1);
            // S1：归还前必须让所有核失效该缓冲的翻译（别的核可能正按旧 TLB
            // 读写它；帧一旦被复用就是静默内存破坏）。整块一次失效。
            PT::shootdown_all();
            crate::deallocate_frame(PhysFrame::from_paddr_raw(base));
        } else {
            // 一页都没映射 = 没有任何帧可归还。显式记录，不静默。
            klib::warn!("[user-space] munmap_dma: no mapped page in area, nothing freed");
        }
        self.cow_pages
            .lock()
            .retain(|cow| cow.vaddr < vaddr || cow.vaddr >= end);
        self.areas.lock().remove(area_idx);
        if vaddr < core.next_mmap {
            core.next_mmap = vaddr;
        }
        Ok(())
    }

    /// 返回某块 DMA 一致性缓冲的起始物理地址（阶段二）。
    ///
    /// vaddr 须是先前 alloc_dma_user 返回的缓冲起始（某块 UserAreaKind::DmaBuffer 区
    /// 的起点）；返回其基物理地址供驱动编程设备 DMA 描述符。非 DmaBuffer 区起点 →
    /// None（不泄露任意地址空间的物理地址给调用者）。
    pub fn dma_base_phys(&self, vaddr: u64) -> Option<u64> {
        const PAGE: u64 = 4096;
        if vaddr % PAGE != 0 {
            return None;
        }
        let areas = self.areas.lock();
        let area = areas
            .iter()
            .find(|a| matches!(a.kind, UserAreaKind::DmaBuffer { .. }) && a.start.as_u64() == vaddr)?;
        let core = self.core.lock();
        core.pt.translate(VirtAddr::new(area.start.as_u64()))
            .map(|p| p.as_u64())
    }

    /// 解除匿名 `mmap` 区间 `[start, start + len)`。
    ///
    /// `start` 必须 4KiB 对齐，`len` 必须非零且为 4KiB 的整数倍。整个请求必须
    /// 落在**同一个**由 [`mmap_user`] 创建的匿名区域内；这禁止借由 `munmap`
    /// 删除 ELF、堆、栈或共享内存等具有不同生命周期/所有权的映射。
    ///
    /// 已按需补页的叶 PTE 会真实解除并将帧交还给 frame allocator；尚未补页的
    /// 页面没有帧，只从区域记账中删除。完成后地址不再属于 demand-paging 区域，
    /// 因此随后的访问会被 #PF 路径拒绝而非重新分配。
    /// 公开互操作入口（ADR-035 D4 内部自锁）。
    ///
    /// 解除映射改 pt 结构 + 同步删 cow/areas 记账 + 回退游标 → 全程持 `core` 锁，
    /// 保证 PTE 解除与记账移除对并发读者原子一致。游标（core.next_mmap）在锁内改。
    /// 修改一段**已映射**用户内存的权限（mprotect，3P4-5）。
    ///
    /// 机制与 [`Self::cow_fault_locked`] 同源（那是同帧 remap 的既有先例）：逐页
    /// `unmap`（清 PTE + 本核 `invlpg`）→ [`PT::shootdown_one`]（跨核会合失效，
    /// **返回即各核已 invlpg**）→ **同一物理帧** `map` 新权限。
    ///
    /// 顺序不可换：必须先让所有核丢掉旧翻译，再装入新 PTE。全程持 `core` 粗锁，
    /// 缺页处理器同锁——故窗口内不会有核用旧权限回填（S21）。
    ///
    /// 只接受**已映射**的页：未映射页如实 `NotFound`。mprotect 不负责补页（那是缺页
    /// 路径的职责），静默跳过会让调用方以为权限已改（S09）。
    pub fn protect_user(&self, start: u64, len: u64, flags: PageFlags) -> Result<(), PT::Error> {
        const PAGE_SIZE: u64 = 4096;
        if len == 0 || start % PAGE_SIZE != 0 || len % PAGE_SIZE != 0 {
            return Err(Error::InvalidParam.into());
        }
        let end = start.checked_add(len).ok_or(Error::InvalidParam)?;
        if start < USER_BASE || end > USER_TOP || end <= start {
            return Err(Error::InvalidParam.into());
        }
        let mut core = self.core.lock();

        // 目标区间必须完整落在**单个**已有区域内：跨区域改权限语义含混（各区所有权与
        // 释放策略不同），如实拒绝，调用方按区域粒度调用。
        let area = {
            let areas = self.areas.lock();
            let Some(a) = areas
                .iter()
                .copied()
                .find(|a| start >= a.start.as_u64() && end <= a.end.as_u64())
            else {
                return Err(Error::NotFound.into());
            };
            a
        };

        // **不再要求「每页都已映射」**（语义忠实性审查：POSIX 的 mprotect 改的是**映射的
        // 权限**，与页是否已驻留无关）。此前这里先扫一遍、任何未映射页直接 NotFound ⇒
        // 「对从未触碰过的 mmap 区 mprotect」在本该成功时报 ENOENT。
        //
        // 未驻留页的**新权限由函数末尾的区域记账生效**（区间被切成三段，中段带新 flags）
        // ⇒ 该页首次触碰时按新权限提交。故下面逐页只处理**已驻留**的页。
        let mut vaddr = start;
        while vaddr < end {
            // 未驻留：跳过（不是错误）。
            if core.pt.translate(VirtAddr::new(vaddr)).is_none() {
                vaddr += PAGE_SIZE;
                continue;
            }
            let phys = core
                .pt
                .unmap(VirtAddr::new(vaddr))
                .map_err(|_| Error::NotFound)?;
            PT::shootdown_one(vaddr);
            // **COW 共享页绝不能按请求权限直接重映射**：那会让父子拿到同一物理帧的
            // 双写窗口，COW 语义整体击穿（`cow_fault_locked` 的注释写明了这个后果，
            // 但本函数此前**根本没查 `cow_pages`**）。
            //
            // 正确语义：硬件 PTE 保持**写保护**，把「期望权限」记进 COW 记账；
            // 首次写故障由 `cow_fault_locked` 复制出私有帧并按期望权限映射。
            // 于是 `mprotect(PROT_WRITE)` 的语义仍然生效，而父子隔离不被破坏。
            let cow_idx = self.cow_pages.lock().iter().position(|c| c.vaddr == vaddr);
            let map_flags = if cow_idx.is_some() {
                readonly_flags(flags)
            } else {
                flags
            };
            core.pt
                .map(VirtAddr::new(vaddr), phys, PageSize::Size4K, map_flags)
                .map_err(|_| Error::NoSpace)?;
            if let Some(i) = cow_idx {
                self.cow_pages.lock()[i].flags = flags;
            }
            vaddr += PAGE_SIZE;
        }

        // 区间记账：把 [start,end) 从原区域切出，中段按新权限记录（左右两片保留原属性）。
        // 与 munmap_anonymous 同款「先 remove 再重推」纪律，保证不出现重叠记录。
        let mut areas = self.areas.lock();
        let idx = areas
            .iter()
            .position(|a| a.start.as_u64() == area.start.as_u64() && a.end.as_u64() == area.end.as_u64());
        if let Some(i) = idx {
            let removed = areas.remove(i);
            if removed.start.as_u64() < start {
                areas.push(UserArea {
                    end: VirtAddr::new(start),
                    ..removed
                });
            }
            areas.push(UserArea {
                start: VirtAddr::new(start),
                end: VirtAddr::new(end),
                flags,
                ..removed
            });
            if end < removed.end.as_u64() {
                areas.push(UserArea {
                    start: VirtAddr::new(end),
                    ..removed
                });
            }
        }
        Ok(())
    }

    pub fn munmap_anonymous(&self, start: u64, len: u64) -> Result<(), PT::Error> {
        const PAGE_SIZE: u64 = 4096;
        if len == 0 || start % PAGE_SIZE != 0 || len % PAGE_SIZE != 0 {
            return Err(Error::InvalidParam.into());
        }
        let end = start.checked_add(len).ok_or(Error::InvalidParam)?;
        if start < USER_BASE || end > USER_TOP || end <= start {
            return Err(Error::InvalidParam.into());
        }
        let mut core = self.core.lock();

        // 先完整验证所有权和边界，任何非法请求均在修改页表/记账前失败。
        //
        // **区间语义**：目标区间可以由多个 `AnonymousMmap` 区域拼成——`protect_user`
        // 会把一个 mmap 区域按权限切成多片（同一对象不同段权限不同），而 POSIX 的
        // munmap 认的是**地址区间**。旧实现只找"单个完整覆盖的区域"，于是
        // 「整段 mmap → 按段 mprotect → 整段 munmap」这条最自然的用法必然 NotFound
        // （实测：rtld 的 dlclose 对 12288 字节的 .so 整段 munmap 得到 NotFound）。
        // 规划时**同时**记下每段的帧所有权：只有 `AnonymousMmap` 的帧归本地址空间，
        // `FileMmap` 的帧由内核全局文件页缓存持有（跨进程共享）——在这里逐页
        // `deallocate_frame` 会把别的进程还在用的页交还给 buddy（静默内存破坏）。
        let (plan, spans) = {
            let areas = self.areas.lock();
            let plan = plan_anonymous_unmap(&areas, start, end)?;
            let mut spans: Vec<(u64, u64, bool)> = Vec::new();
            for a in areas.iter() {
                if a.end.as_u64() <= start || a.start.as_u64() >= end {
                    continue;
                }
                spans.push((
                    a.start.as_u64(),
                    a.end.as_u64(),
                    a.kind == UserAreaKind::AnonymousMmap,
                ));
            }
            (plan, spans)
        };

        // PTE 与数据帧始终成对释放。translate 为 None 的页是尚未 demand-fault 的
        // 预留页；它没有任何资源可回收，但仍必须从区域范围中移除。
        let mut vaddr = start;
        while vaddr < end {
            // 本页的帧归谁：查所在区域。落在任何区域之外时保守按「不归还」处理。
            let owned = spans
                .iter()
                .find(|(s, e, _)| *s <= vaddr && vaddr < *e)
                .map(|(_, _, o)| *o)
                .unwrap_or(false);
            if let Some(phys) = core.pt.translate(VirtAddr::new(vaddr)) {
                core.pt.unmap(VirtAddr::new(vaddr))?;
                // S1（SMP 审计）：归还物理帧前必须让**所有**核失效该翻译。
                //
                // `pt.unmap` 内部的 `flush_tlb` 只发本核 `invlpg`；而线程已跨核
                // 分布（实测同进程两个线程分别落在核 1 / 核 2）。别的核 TLB 里若
                // 仍缓存旧翻译，就还能读写这个刚被 `deallocate_frame` 归还的帧；
                // 帧一旦被 buddy 复用给别人，就是**静默内存破坏**（不是崩溃，
                // 更糟：改的是别人的数据）。
                //
                // 会合语义：`shootdown_one` 返回时各核均已 `invlpg`，故紧随其后
                // 的 `deallocate_frame` 是安全的——这正是"等确认"不可省的原因。
                PT::shootdown_one(vaddr);
                if owned {
                    deallocate_frame(PhysFrame::from_paddr_raw(phys.as_u64()));
                }
            }
            vaddr += PAGE_SIZE;
        }

        // COW 记录与 PTE 同步删除，防止后续 #PF 将已经 munmap 的页错误视为 COW 页。
        self.cow_pages
            .lock()
            .retain(|cow| cow.vaddr < start || cow.vaddr >= end);

        // 区间记账：整段命中的区域全部移除，部分重叠的由 plan 给出剩余片段。
        // `plan.remove` **已按下标降序**（见 UnmapPlan 的说明），按序 remove 即安全。
        // 先全部移除、再推回剩余片段，保证同一匿名区间不出现重叠的重复记录。
        let mut areas = self.areas.lock();
        for i in plan.remove {
            areas.remove(i);
        }
        for a in plan.keep {
            areas.push(a);
        }
        drop(areas);

        // MD2：释放区间若位于 mmap 游标之下，把游标回退到该区间起点——线性
        // 扫描只向游标上方找空隙，不回退则刚释放的地址带永远不可复用（虚拟
        // 区间单向往上泄漏）。回退是安全的：find_free_region 仍会避开全部
        // 已声明区域，且紧邻释放点的复用正是期望行为。
        if start < core.next_mmap {
            core.next_mmap = start;
        }
        Ok(())
    }

    /// 在用户半区找一个能容纳 `size`（页对齐）的空闲虚拟区间，不记账。
    ///
    /// 采用**确定性线性扫描**（非翻倍步进）：收集所有已声明区域，排序后从
    /// `next_mmap` 起逐个空隙寻找能容纳 `size` 的区间。这样保证**穷尽**——
    /// 只要存在足够大的空隙就一定能找到，不会像翻倍步进那样跳过大段空闲区间
    /// 而误报"no free mmap region"。扫描区间数即已声明区域数，规模很小。
    ///
    /// 返回区间起始地址（页对齐），仅供调用方决定（`mmap_user` 记账为按需分页
    /// 预留区；`map_shm` 记账为共享内存映射）。
    /// 空闲扫描辅助：只读 areas/shm 集合，**不触碰 `core` 锁**（避免与已持锁的
    /// 调用方重入死锁）。扫描起点游标 `cursor`（即 `core.next_mmap`）由持锁调用方
    /// （mmap_user / map_mmio_user / map_shm）传入——游标属 core 锁保护状态，调用方
    /// 须在锁内取值传入。
    fn find_free_region(&self, cursor: u64, size: u64) -> Option<u64> {
        if size == 0 {
            return None;
        }
        let mut regions: Vec<(u64, u64)> = self
            .areas
            .lock()
            .iter()
            .map(|a| (a.start.as_u64(), a.end.as_u64()))
            .collect();
        // 共享内存映射区也要参与空隙计算，避免与 shm 区重叠。
        for s in self.shm_maps.lock().iter() {
            regions.push((s.vaddr, s.end));
        }
        regions.sort_unstable();

        let top_limit = USER_STACK_TOP - 8 * 1024 * 1024;
        let candidate = align_up(cursor, 4096);
        let mut prev_end = candidate;
        for (rs, re) in regions.iter() {
            let rs = align_up(*rs, 4096);
            let gap_start = candidate.max(prev_end);
            if gap_start < rs {
                let end = gap_start.checked_add(size).unwrap_or(u64::MAX);
                if end <= rs && end <= top_limit {
                    return Some(gap_start);
                }
            }
            prev_end = prev_end.max(*re);
        }
        let gap_start = candidate.max(prev_end);
        if gap_start < top_limit {
            let end = gap_start.checked_add(size).unwrap_or(u64::MAX);
            if end <= top_limit {
                return Some(gap_start);
            }
        }
        None
    }

    /// 把共享内存对象 `id` 的物理帧映射到本地址空间（M5 IPC）。
    ///
    /// 分配一段空闲虚拟区间，把 `frames` 逐页映射（带 user/可写）。**不**把该
    /// 区间记入 `areas`（帧归 shm 对象所有，多进程共享，解映射时不能释放），
    /// 而记入独立的 `shm_maps`。返回映射起始虚拟地址。
    /// 公开互操作入口（ADR-035 D4 内部自锁）。映射改 pt 结构 + 更新游标 + shm 记账
    /// 成套在 `core` 锁内完成；空闲扫描以游标传入 `find_free_region`（不重入 core）。
    pub fn map_shm(&self, id: u64, frames: &[u64], size: u64) -> Result<u64, PT::Error> {
        // B4：size 经 IPC 路径最终源自用户，对齐前 checked。
        let size = align_up_checked(size, 4096).ok_or(Error::InvalidParam)?;
        let npages = (size / 0x1000) as usize;
        if npages == 0 || frames.len() < npages {
            return Err(Error::InvalidParam.into());
        }
        let mut core = self.core.lock();
        let gap_start = self.find_free_region(core.next_mmap, size).ok_or(Error::NoSpace)?;
        let flags = PageFlags::empty().writable().user();
        self.check_area_quota(size)?;
        for i in 0..npages {
            core.pt.map(
                VirtAddr::new(gap_start + (i as u64) * 0x1000),
                PhysAddr::new(frames[i]),
                PageSize::Size4K,
                flags,
            )?;
        }
        core.next_mmap = gap_start + size;
        self.shm_maps.lock().push(ShmMap {
            id,
            vaddr: gap_start,
            end: gap_start + size,
        });
        Ok(gap_start)
    }

    /// 解除本地址空间对共享内存对象 `id` 的映射（**不释放帧**，帧归 shm 对象）。
    ///
    /// 找到该 id 的映射区间，逐页 `unmap`（返回物理帧但交给 shm 对象管理），
    /// 并从 `shm_maps` 记账移除。返回被解映射的区间起始地址。
    /// 公开互操作入口（ADR-035 D4 内部自锁）：逐页清 pt PTE + 移除记账在 core 锁内
    /// 成套完成（帧不释放，归 shm 对象）。
    pub fn unmap_shm(&self, id: u64) -> Result<u64, PT::Error> {
        let mut core = self.core.lock();
        let mut maps = self.shm_maps.lock();
        let Some(idx) = maps.iter().position(|m| m.id == id) else {
            return Err(Error::NotFound.into());
        };
        let m = maps[idx];
        let mut v = m.vaddr;
        while v < m.end {
            // 忽略解映射结果（帧不在此释放，交由 shm 对象 / 最后一次 unmap 时释放）。
            let _ = core.pt.unmap(VirtAddr::new(v));
            v += 0x1000;
        }
        maps.remove(idx);
        Ok(m.vaddr)
    }

    /// 共享内存映射数（诊断）。
    #[allow(dead_code)]
    pub fn shm_map_count(&self) -> usize {
        self.shm_maps.lock().len()
    }

    /// 共享内存映射条目快照（ADR-014 共享语义：`sys_munmap` 按 vaddr 反查
    /// 命中对象 id，走 `ipc::shm_unmap`）。只读拷贝，不持有内部锁返回。
    pub fn shm_maps(&self) -> alloc::vec::Vec<ShmMap> {
        self.shm_maps.lock().clone()
    }

    /// 在固定栈顶下方预留用户栈区（向下增长，按需分页）。
    ///
    /// 返回栈顶虚拟地址（高地址端）。栈区起点 = 栈顶 - 栈大小。
    /// 公开互操作入口（ADR-035 D4 内部自锁）。
    ///
    /// 栈预留不直接改 pt/游标，但为与并发写者（mmap_user/map_shm/map_mmio_user 等
    /// 同锁）就地址空间虚拟布局保持一致，取 `core` 锁做互斥；重叠检查/记账走
    /// areas 自身锁的辅助（`overlaps`/`reserve_user`，不重入 core）。
    pub fn setup_stack(&self, size: u64) -> Result<u64, PT::Error> {
        // S19：size 是外部（可能用户可控）参数——用 align_up_checked 防
        // `size+4095` 在 size 接近 u64::MAX 时回绕成小值、算出错误栈区间。
        // 溢出如实译 OutOfRange，绝不静默绕过大栈限制。
        let size = align_up_checked(size, 4096).ok_or(Error::OutOfRange)?;
        let top = USER_STACK_TOP;
        let bottom = top - size;
        if bottom < USER_BASE {
            return Err(Error::OutOfRange.into());
        }
        let _core = self.core.lock();
        if self.overlaps(bottom, top) {
            return Err(Error::AlreadyExists.into());
        }
        self.reserve_user(
            VirtAddr::new(bottom),
            VirtAddr::new(top),
            PageSize::Size4K,
            PageFlags::empty().writable(),
        )?;
        Ok(top)
    }

    /// `brk` 雏形：调整堆断点。
    ///
    /// - 传入 `0`：仅查询当前断点。
    /// - 传入新断点：若在 `[USER_HEAP_BASE, 栈底)` 内则更新（可收缩），返回新断点。
    /// - 扩展：记录新断点，访问新堆区由 `handle_page_fault` 按需补页。
    /// - 收缩：收窄堆区域的 `end`，并解映射/释放 `[new_break, 旧断点)` 内已补页，
    ///   保证进程无法访问"已归还"的堆内存。
    /// 公开互操作入口（ADR-035 D4 内部自锁）。
    ///
    /// 堆断点读写与收缩/扩展记账（areas）+ 收缩解映射（unmap_range）成套在
    /// `core` 锁内完成：断点（core.heap_break）与 pt/areas 一致性对并发读者原子。
    /// 收缩内部经 `unmap_range_locked`（同临界区），禁止再取公开包装（不可重入）。
    pub fn brk(&self, new_break: u64) -> Result<u64, PT::Error> {
        let mut core = self.core.lock();
        if new_break == 0 {
            return Ok(core.heap_break);
        }
        if new_break < USER_HEAP_BASE || new_break >= USER_STACK_TOP {
            return Err(Error::OutOfRange.into());
        }
        let new_break = align_up(new_break, 4096);
        let old_break = core.heap_break;
        if new_break < old_break {
            // 收缩：收窄堆区域的 end，并解映射/释放 [new_break, heap_break) 内已补页，
            // 避免进程访问"已归还"的堆内存（越权读写/信息泄露）。
            let mut areas = self.areas.lock();
            if let Some(a) = areas
                .iter_mut()
                .find(|a| a.start.as_u64() == USER_HEAP_BASE)
            {
                a.end = VirtAddr::new(new_break);
            }
            drop(areas);
            self.unmap_range_locked(&mut core, new_break, old_break);
        } else if new_break > old_break {
            // 扩展：把 [heap_base, new_break) 声明为按需分页区。
            //
            // 配额先于一切变更（RLIMIT_AS：增长量计入区域总量）。
            self.check_area_quota(new_break - core.heap_break)?;
            //
            // 先校验目标区间与既有**非堆**区域及共享内存映射无重叠。堆区自身
            // （start == USER_HEAP_BASE）是被扩展对象，豁免。若放行重叠，
            // handle_page_fault 会按 Vec 顺序取第一个匹配 area 补页：页归谁、
            // 用什么权限全看记录顺序——同进程内可对"声称只读的 mmap 区"获得
            // 可写页，或反之（mm1.md MM2）。返回 AlreadyExists，与 setup_stack
            // 的既有纪律一致。
            let heap_clashes = |areas: &[UserArea], shms: &[ShmMap]| -> bool {
                let intersects = |as_: u64, ae: u64| !(new_break <= as_ || USER_HEAP_BASE >= ae);
                areas.iter().any(|a| {
                    a.start.as_u64() != USER_HEAP_BASE && intersects(a.start.as_u64(), a.end.as_u64())
                }) || shms.iter().any(|s| intersects(s.vaddr, s.end))
            };
            if heap_clashes(&self.areas.lock(), &self.shm_maps.lock()) {
                return Err(Error::AlreadyExists.into());
            }
            // 若之前从未声明堆区，创建；否则更新现有堆区的 end。
            let mut areas = self.areas.lock();
            let mut found = false;
            for a in areas.iter_mut() {
                if a.start.as_u64() == USER_HEAP_BASE {
                    a.end = VirtAddr::new(new_break);
                    a.flags = PageFlags::empty().writable().user();
                    found = true;
                    break;
                }
            }
            drop(areas);
            if !found {
                self.reserve_user(
                    VirtAddr::new(USER_HEAP_BASE),
                    VirtAddr::new(new_break),
                    PageSize::Size4K,
                    PageFlags::empty().writable(),
                )?;
            }
        }
        core.heap_break = new_break;
        Ok(core.heap_break)
    }

    /// 当前堆断点。断点在 core 锁内（heap_break 归入粗锁）→ 取锁读一致快照。
    pub fn heap_break(&self) -> u64 {
        let core = self.core.lock();
        core.heap_break
    }
}

impl<PT> Drop for UserAddressSpace<PT>
where
    PT: PageTable,
{
    /// 地址空间析构即回收全部物理资源（进程退出 / 调度器 `terminate` 丢弃 `Process`
    /// 时自动触发），保证"进程退出后页表/帧不泄漏"。
    ///
    /// Arc 共享下本 Drop 仅在**最后一次引用**释放时运行。此时对象正析构、核心字段
    /// `core` 尚存活；`destroy` 在内部取 `core` 锁是**首次获取**（非重入），不会
    /// 自锁死锁——锁内 `destroyed` 守卫保证与显式 `destroy` 竞争时的幂等。
    fn drop(&mut self) {
        self.destroy();
    }
}

/// `mmap` 的 `prot` 位（3P4-4）。**单点定义**：内核 syscall 层与 libsys 共用同一编号。
pub const PROT_READ: u64 = klib::abi_generated::PROT_READ;
pub const PROT_WRITE: u64 = klib::abi_generated::PROT_WRITE;
pub const PROT_EXEC: u64 = klib::abi_generated::PROT_EXEC;
/// 显式请求「读 + 写」（3 = READ|WRITE）。**要 RW 就传它**——
/// `prot == 0` 现在是 POSIX 的 **PROT_NONE**，不再是「默认 RW」（见下）。
pub const PROT_DEFAULT: u64 = klib::abi_generated::PROT_DEFAULT;

/// 由 `prot` 位构造映射权限，并在**唯一入口**拒绝 W+X（3P4-4）。
///
/// 为什么**拒绝**而不是静默降级：W^X 是运行期可执行内存的安全前提。静默丢掉 EXEC 会让
/// 调用方以为拿到了可执行页（JIT 运行时随后把控制流跳进去 → 取指失败），静默丢掉 WRITE
/// 则会让调用方以为写成功。两者都是"把失败伪装成成功"（S09），故此处响亮
/// `InvalidParam`，由调用方如实上抛；未知位同样不静默忽略。
pub fn map_flags_from_prot(prot: u64) -> Result<PageFlags, Error> {
    if prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
        return Err(Error::InvalidParam);
    }
    // `prot == 0` = POSIX **PROT_NONE**：映射**存在但不可访问**（语义忠实性审查登记项⑥）。
    //
    // 表示法：映射保持 present（页表项在册），但**不带 user 位** ⇒ 用户态任何访问都触发
    // 保护性 #PF（SIGSEGV），而内核仍看得到这段映射（不会被当成「未映射」去走栈增长等路径）。
    // `PageFlags::empty()` 正是这个意思——present 由映射路径统一置位。
    //
    // **历史语义已改**：此前 `prot == 0` 被解释成 `PROT_DEFAULT`（RW），于是
    // `mmap(len, 0)` 的调用方**拿到一段可写内存**——它要的是「不可访问」（典型用法：guard page），
    // 却得到了可读可写页。这是把「拒绝访问」伪装成「可以访问」，比不实现更糟（S09）。
    // 需要 RW 的调用方传 `PROT_DEFAULT`（`libsys::mmap` 已改为显式传它）。
    if prot == 0 {
        return Ok(PageFlags::empty());
    }
    let writable = prot & PROT_WRITE != 0;
    let executable = prot & PROT_EXEC != 0;
    if writable && executable {
        return Err(Error::InvalidParam);
    }
    let mut pf = PageFlags::empty().user();
    if writable {
        pf = pf.writable();
    }
    if executable {
        pf = pf.executable();
    }
    Ok(pf)
}

/// 栈增长规划（**纯函数**，host 单测锚定）：给定当前预留起点、故障地址与增长下界，
/// 返回（新的预留起点，需提交的新增字节数）；不在可增长范围内返回 None。
///
/// 按页扩展（一次故障只承诺它实际触碰的那一页），故提交量 = 起点下移的字节数。
pub(crate) fn plan_stack_growth(
    cur_start: u64,
    fault_vaddr: u64,
    limit_bottom: u64,
) -> Option<(u64, u64)> {
    let page = PageSize::Size4K.bytes();
    let fault_page = fault_vaddr & !(page - 1);
    if fault_page >= cur_start || fault_page < limit_bottom {
        return None;
    }
    Some((fault_page, cur_start - fault_page))
}

/// 预补页范围规划（**纯函数**，host 单测锚定）：给定用户缓冲区起点与长度，
/// 返回需要逐页处理的页对齐范围 `(first_page, end)`。
///
/// - 起点**向下取整**到页（缓冲区可以起于页中）；
/// - 终点保持 `start + len` 原值（末页只需处理到实际触及的字节所在页）；
/// - `len == 0` 返回 `(aligned, aligned)`——"无页可处理"，与
///   [`UserAddressSpace::is_range_mapped`] 对零长度先返回 true 的口径一致；
/// - 区间越出用户半区或 `start + len` 回绕返回 `None`（调用方按非法处理）。
pub(crate) fn fault_plan(start: u64, len: u64) -> Option<(u64, u64)> {
    const PAGE: u64 = 0x1000;
    let aligned = start & !(PAGE - 1);
    if len == 0 {
        return Some((aligned, aligned));
    }
    let end = start.checked_add(len)?;
    if start < USER_BASE || end > USER_TOP {
        return None;
    }
    Some((aligned, end))
}

/// 一次匿名 `munmap` 的**区域记账计划**（纯函数产出：不碰页表、不取锁）。
pub(crate) struct UnmapPlan {
    /// 需要整段移除的区域索引，**已按下标降序**——调用方按此顺序 `remove` 即安全。
    ///
    /// 为什么不是按地址序：`protect_user` 切分区域后 `areas` 的**下标顺序不再与
    /// 地址顺序一致**（切分出的碎片被 push 到表尾；而 munmap 会把 `next_mmap` 回退，
    /// 后续 mmap 可能落在低地址）。照地址序 `remove` 会删错元素——那是**静默的记账
    /// 破坏**，下游任何一次分配都可能踩到它。
    pub remove: Vec<usize>,
    /// 与目标区间部分重叠的区域在移除后需要重推的剩余片段（左片/右片）。
    pub keep: Vec<UserArea>,
}

/// 为匿名 `munmap` 的 `[start, end)` 规划区域记账（**纯函数，可宿主测试**）。
///
/// 语义（POSIX munmap 是**区间**语义，不是"一个区域"语义）：
/// - 区间必须逐字节由 `AnonymousMmap` **或 `FileMmap`** 区域覆盖且**无空洞**，否则 `NotFound`；
///   跨到别的区域类型（Fixed/Reserved/Stack/DeviceMmap/DmaBuffer）同样是
///   `NotFound`——那些区域不归匿名 munmap 管，生命周期由各自 API 负责；
/// - 完整落在区间内的区域整段移除；
/// - 部分重叠的区域按区间**外**的剩余部分重推（左片、右片，可同时存在）。
///
/// 抽出纯函数的理由：这是"跨区域 / 空洞 / 所有权"三类边界条件的**唯一落点**，
/// 而它依赖的 `areas` 只是纯数据。放在可宿主测试的函数里，边界条件能逐条钉住，
/// 而不是只在 QEMU 里靠一次真实 dlclose 间接暴露。
fn plan_anonymous_unmap(areas: &[UserArea], start: u64, end: u64) -> Result<UnmapPlan, Error> {
    let mut hit: Vec<usize> = Vec::new();
    for (i, a) in areas.iter().enumerate() {
        if a.end.as_u64() <= start || a.start.as_u64() >= end {
            continue;
        }
        // **文件映射也归 munmap 管**（2026-12-23 修）：rtld 现在按页分类装载——只读页走
        // `mmap_file_fixed`（`FileMmap`）、可写页走匿名映射，于是一个 `.so` 的地址区间里
        // **两种区域交替出现**。只认 `AnonymousMmap` 时，`dlclose` 的整段 munmap 必然
        // `NotFound`（实测：`munmap(0x10113a000, 12288) 失败: NotFound`）。
        // 帧的所有权差别由调用方按区域类型处理，不影响「这段区间能不能 unmap」。
        if !matches!(a.kind, UserAreaKind::AnonymousMmap | UserAreaKind::FileMmap)
            || a.size != PageSize::Size4K
        {
            return Err(Error::NotFound);
        }
        hit.push(i);
    }
    if hit.is_empty() {
        return Err(Error::NotFound);
    }
    // 按起点排序后必须首尾相接并恰好覆盖 [start, end)：任何空洞都说明区间里混进了
    // 不属于本调用方的地址，如实拒绝，而不是"尽力释放能释放的那部分"。
    // 用 sort_unstable_by_key（ipnsort，就地）而不是 sort_by_key：后者走 driftsort，
    // 实测栈帧 8,408 B；本函数由 munmap 系统调用调用，跑在 16 KiB 的 syscall 栈上。
    hit.sort_unstable_by_key(|&i| areas[i].start.as_u64());
    let mut cursor = start;
    for &i in &hit {
        if areas[i].start.as_u64() > cursor {
            return Err(Error::NotFound);
        }
        if areas[i].end.as_u64() > cursor {
            cursor = areas[i].end.as_u64();
        }
    }
    if cursor < end {
        return Err(Error::NotFound);
    }
    let mut keep = Vec::new();
    for &i in &hit {
        let a = areas[i];
        if a.start.as_u64() < start {
            keep.push(UserArea {
                end: VirtAddr::new(start),
                ..a
            });
        }
        if a.end.as_u64() > end {
            keep.push(UserArea {
                start: VirtAddr::new(end),
                ..a
            });
        }
    }
    // 覆盖检查需要**按地址**排序（上面的 `hit.sort_by_key`），而移除必须**按下标降序**。
    // 两者不可混用，故这里再排一次——顺序是契约的一部分，不是实现细节。
    let mut remove = hit;
    remove.sort_unstable_by(|a, b| b.cmp(a));
    Ok(UnmapPlan { remove, keep })
}

#[cfg(test)]
mod fault_plan_tests {
    use super::*;

    #[test]
    fn aligns_start_down_and_keeps_end_exact() {
        // 起于页中：起点下取整到页，终点保持 start+len（末页不必补到页尾）。
        assert_eq!(
            fault_plan(USER_HEAP_BASE + 0x1005, 8),
            Some((USER_HEAP_BASE + 0x1000, USER_HEAP_BASE + 0x100d))
        );
    }

    #[test]
    fn zero_length_plans_no_pages() {
        // 零长度 = 无页可处理（与 is_range_mapped 的 len==0 先返回 true 同口径）。
        let (first, end) = fault_plan(USER_HEAP_BASE + 0x2005, 0).expect("zero-len is valid");
        assert_eq!(first, end, "零长度不得规划出任何页");
    }

    #[test]
    fn start_plus_len_overflow_is_invalid() {
        // 回绕即非法：绝不静默得到一个"看起来合法"的短区间。
        assert_eq!(fault_plan(u64::MAX - 3, 16), None);
    }

    #[test]
    fn crossing_user_top_is_invalid() {
        assert_eq!(fault_plan(USER_TOP - 4, 8), None);
        // 恰好贴到 USER_TOP 上界：合法（右开区间）。
        assert_eq!(
            fault_plan(USER_TOP - 0x1000, 0x1000),
            Some((USER_TOP - 0x1000, USER_TOP))
        );
    }

    #[test]
    fn above_user_top_is_invalid() {
        // 用户半区之上的内核地址：即使整段不跨界，也不得被规划为补页目标。
        assert_eq!(fault_plan(USER_TOP + 0x1000, 0x1000), None);
        // USER_BASE 是 0（低半区起点），故"低于下界"只能取内核半区地址，
        // 与上一行同族；此处不构造 USER_BASE - 1（编译期即溢出）。
        assert!(USER_BASE == 0);
    }
}

#[cfg(test)]
mod mmap_prot_tests {
    use super::*;

    #[test]
    fn prot_none_is_present_but_inaccessible() {
        // `prot == 0` = POSIX **PROT_NONE**（登记项⑥）：present 但**不带 user 位**
        // ⇒ 用户态任何访问都触发保护性 #PF。此前这条断言写的是「prot==0 = RW」，
        // 那正是缺陷本身（要 guard page 的调用方拿到可写内存）。
        let pf = map_flags_from_prot(0).expect("prot none");
        assert!(!pf.is_user());
        assert!(!pf.is_writable());
        assert!(!pf.is_executable());
    }

    #[test]
    fn prot_default_is_read_write() {
        // 要 RW 就显式传 `PROT_DEFAULT`。
        let pf = map_flags_from_prot(PROT_DEFAULT).expect("default");
        assert!(pf.is_writable());
        assert!(pf.is_user());
    }

    #[test]
    fn read_only_is_not_writable() {
        let pf = map_flags_from_prot(PROT_READ).expect("ro");
        assert!(!pf.is_writable());
        assert!(pf.is_user());
    }

    #[test]
    fn wx_is_rejected_loudly() {
        // W^X 单点门禁：写 + 执行同页 → 拒绝（不静默降级）。
        assert_eq!(
            map_flags_from_prot(PROT_READ | PROT_WRITE | PROT_EXEC),
            Err(Error::InvalidParam)
        );
    }

    #[test]
    fn rx_is_accepted() {
        let pf = map_flags_from_prot(PROT_READ | PROT_EXEC).expect("rx");
        assert!(!pf.is_writable());
        assert!(pf.is_user());
    }

    #[test]
    fn unknown_bits_are_rejected() {
        // 未知位不静默忽略（与 OpenFlags 的宽松掩码不同：权限位误读是安全问题）。
        assert_eq!(map_flags_from_prot(1 << 9), Err(Error::InvalidParam));
    }
}

#[cfg(test)]
mod stack_growth_tests {
    use super::plan_stack_growth;

    const TOP: u64 = 0x0000_7FFF_0000_0000;
    const PAGE: u64 = 0x1000;

    #[test]
    fn grows_down_to_the_faulting_page_and_commits_only_that() {
        // 初始预留只覆盖栈顶 2 页；故障落在其下 3 页处 → 起点下移到故障页，
        // 提交量 = 下移的字节数（只承诺**确实被触碰**的页）。
        let cur_start = TOP - 2 * PAGE;
        let fault = TOP - 5 * PAGE;
        let limit = TOP - 1024 * PAGE;
        let (new_start, grow) = plan_stack_growth(cur_start, fault, limit).expect("可增长");
        assert_eq!(new_start, fault, "起点下移到故障页");
        assert_eq!(grow, 3 * PAGE, "只提交下移的 3 页");
        assert_eq!(new_start + grow, cur_start, "新增范围与旧起点无缝衔接");
    }

    #[test]
    fn fault_inside_reserved_area_is_not_a_growth() {
        // 已在预留范围内 → 不是增长（走普通补页路径，由调用方另行处理）。
        let cur_start = TOP - 2 * PAGE;
        assert_eq!(
            plan_stack_growth(cur_start, TOP - PAGE, TOP - 1024 * PAGE),
            None
        );
    }

    #[test]
    fn fault_below_limit_is_rejected() {
        // 越过增长下界 → 拒绝（进程终止），绝不静默超额。
        let cur_start = TOP - 2 * PAGE;
        let limit = TOP - 10 * PAGE;
        assert_eq!(plan_stack_growth(cur_start, TOP - 11 * PAGE, limit), None);
        // 恰好在界上：可增长（下界含）。
        assert!(plan_stack_growth(cur_start, limit, limit).is_some());
    }

    #[test]
    fn growth_is_page_aligned() {
        // 非页对齐故障地址按页下取整（契约成文，不依赖 cr2 恰好页对齐）。
        let cur_start = TOP - 2 * PAGE;
        let (new_start, grow) = plan_stack_growth(
            cur_start,
            TOP - 4 * PAGE + 0x123,
            TOP - 1024 * PAGE,
        )
        .unwrap();
        assert_eq!(new_start % PAGE, 0);
        assert_eq!(grow % PAGE, 0);
        assert_eq!(new_start, TOP - 4 * PAGE);
    }
}

#[cfg(test)]
mod anonymous_unmap_plan_tests {
    use super::*;
    use alloc::vec;

    fn rw() -> PageFlags {
        map_flags_from_prot(PROT_READ | PROT_WRITE).expect("rw")
    }
    fn rx() -> PageFlags {
        map_flags_from_prot(PROT_READ | PROT_EXEC).expect("rx")
    }
    fn anon(start: u64, end: u64, flags: PageFlags) -> UserArea {
        UserArea {
            start: VirtAddr::new(start),
            end: VirtAddr::new(end),
            size: PageSize::Size4K,
            flags,
            demand_paging: true,
            kind: UserAreaKind::AnonymousMmap,
        }
    }

    #[test]
    fn whole_single_area_removes_it() {
        let a = [anon(0x1000, 0x3000, rw())];
        let p = plan_anonymous_unmap(&a, 0x1000, 0x3000).expect("整段命中");
        assert_eq!(p.remove, vec![0]);
        assert!(p.keep.is_empty());
    }

    #[test]
    fn middle_of_single_area_keeps_both_sides() {
        let a = [anon(0x1000, 0x5000, rw())];
        let p = plan_anonymous_unmap(&a, 0x2000, 0x3000).expect("中段切除");
        assert_eq!(p.remove, vec![0]);
        assert_eq!(p.keep.len(), 2);
        assert_eq!(p.keep[0].start.as_u64(), 0x1000);
        assert_eq!(p.keep[0].end.as_u64(), 0x2000);
        assert_eq!(p.keep[1].start.as_u64(), 0x3000);
        assert_eq!(p.keep[1].end.as_u64(), 0x5000);
    }

    #[test]
    fn range_spanning_areas_split_by_mprotect_is_accepted() {
        // 这是本轮实测撞到的形态：一个 mmap 区域被 protect_user 按段权限切成多片
        // （RW / RX / RW），随后**整段** munmap。旧实现只认"单个完整覆盖的区域"，
        // 这一条必红；POSIX 的 munmap 是区间语义，必须接受。
        let a = [
            anon(0x1000, 0x2000, rw()),
            anon(0x2000, 0x3000, rx()),
            anon(0x3000, 0x4000, rw()),
        ];
        let p = plan_anonymous_unmap(&a, 0x1000, 0x4000).expect("跨区域整段");
        assert_eq!(p.remove, vec![2, 1, 0], "按下标降序（与地址序一致时也是降序）");
        assert!(p.keep.is_empty());
    }

    #[test]
    fn spanning_areas_with_partial_ends_keeps_only_the_outside() {
        let a = [
            anon(0x1000, 0x2000, rw()),
            anon(0x2000, 0x3000, rx()),
            anon(0x3000, 0x5000, rw()),
        ];
        let p = plan_anonymous_unmap(&a, 0x1800, 0x4000).expect("两端各留一片");
        assert_eq!(p.remove, vec![2, 1, 0]);
        assert_eq!(p.keep.len(), 2);
        assert_eq!(p.keep[0].start.as_u64(), 0x1000);
        assert_eq!(p.keep[0].end.as_u64(), 0x1800);
        assert_eq!(p.keep[1].start.as_u64(), 0x4000);
        assert_eq!(p.keep[1].end.as_u64(), 0x5000);
    }

    #[test]
    fn hole_inside_the_range_is_rejected() {
        // 区间里混进未声明的空洞 -> 那些地址不归本调用方，如实拒绝而不是"尽力释放"。
        let a = [anon(0x1000, 0x2000, rw()), anon(0x3000, 0x4000, rw())];
        assert!(matches!(
            plan_anonymous_unmap(&a, 0x1000, 0x4000),
            Err(Error::NotFound)
        ));
    }

    #[test]
    fn crossing_into_a_non_anonymous_area_is_rejected() {
        // 跨到别的区域类型：其生命周期由各自 API 负责，匿名 munmap 不得染指。
        let a = [
            anon(0x1000, 0x2000, rw()),
            UserArea {
                start: VirtAddr::new(0x2000),
                end: VirtAddr::new(0x3000),
                size: PageSize::Size4K,
                flags: rw(),
                demand_paging: true,
                kind: UserAreaKind::Stack {
                    limit_bottom: VirtAddr::new(0x1000),
                },
            },
        ];
        assert!(matches!(
            plan_anonymous_unmap(&a, 0x1000, 0x3000),
            Err(Error::NotFound)
        ));
    }

    #[test]
    fn range_reaching_past_the_coverage_is_rejected() {
        let a = [anon(0x1000, 0x2000, rw())];
        assert!(matches!(
            plan_anonymous_unmap(&a, 0x1000, 0x3000),
            Err(Error::NotFound)
        ));
    }

    /// **移除顺序必须按下标降序**，而不是按地址序：`protect_user` 切分区域后
    /// `areas` 的下标顺序不再与地址顺序一致（碎片被 push 到表尾；munmap 又会把
    /// `next_mmap` 回退，后续 mmap 可能落在低地址）。照地址序 remove 会**删错元素**
    /// ——静默的记账破坏。
    #[test]
    fn removal_order_is_descending_by_index_not_by_address() {
        let a = [
            anon(0x3000, 0x4000, rw()), // idx 0，地址最大
            anon(0x1000, 0x2000, rw()), // idx 1，地址最小
            anon(0x2000, 0x3000, rw()), // idx 2，地址居中
        ];
        let p = plan_anonymous_unmap(&a, 0x1000, 0x4000).expect("三块拼成完整区间");
        assert_eq!(p.remove, vec![2, 1, 0], "必须按下标降序（地址序是 1,2,0）");
        // 按返回顺序移除，剩下的必须恰好是空集。
        let mut areas = a.to_vec();
        for i in p.remove {
            areas.remove(i);
        }
        assert!(areas.is_empty(), "按返回顺序移除后不应有残留");
    }

    #[test]
    fn no_overlap_at_all_is_rejected() {
        let a = [anon(0x1000, 0x2000, rw())];
        assert!(matches!(
            plan_anonymous_unmap(&a, 0x5000, 0x6000),
            Err(Error::NotFound)
        ));
    }

    fn file_area(start: u64, end: u64, flags: PageFlags) -> UserArea {
        UserArea {
            kind: UserAreaKind::FileMmap,
            ..anon(start, end, flags)
        }
    }

    fn device_area(start: u64, end: u64, flags: PageFlags) -> UserArea {
        UserArea {
            kind: UserAreaKind::DeviceMmap,
            ..anon(start, end, flags)
        }
    }

    /// **被 rtld 按页分类装载过的 `.so` 就是这个形态**：只读页走文件映射（`FileMmap`）、
    /// 可写页与段间空隙走匿名映射，两类区域在地址上**交替**出现，随后 `dlclose` 整段 munmap。
    ///
    /// 旧实现只认 `AnonymousMmap`，于是这条路径必然 `NotFound`
    /// （实测：`munmap(0x10113a000, 12288) 失败: NotFound`，dlclose 永远卸不掉）。
    /// 这条单测就是把那个 bug 钉在宿主上，不必再靠 QEMU 撞。
    #[test]
    fn mixed_anon_and_file_mapping_range_is_accepted() {
        let a = [
            anon(0x1000, 0x2000, rx()),
            file_area(0x2000, 0x4000, rx()),
            anon(0x4000, 0x5000, rw()),
        ];
        let p = plan_anonymous_unmap(&a, 0x1000, 0x5000).expect("匿名+文件混合区间必须接受");
        assert_eq!(p.remove, vec![2, 1, 0], "按下标降序");
        assert!(p.keep.is_empty());
    }

    /// 允许 `FileMmap` **不等于**放宽到所有类型：设备映射的生命周期由各自 API 管，
    /// 混进 munmap 区间仍然必须是 `NotFound`（否则会 unmap 掉别人的 MMIO）。
    #[test]
    fn device_area_in_range_is_still_rejected() {
        let a = [
            anon(0x1000, 0x2000, rw()),
            device_area(0x2000, 0x3000, rw()),
        ];
        assert!(matches!(
            plan_anonymous_unmap(&a, 0x1000, 0x3000),
            Err(Error::NotFound)
        ));
    }
}

/// 向上对齐到页（4KB）。溢出安全版（审计 B4）：`v` 接近 u64::MAX 时裸
/// `v + align - 1` 回绕——debug 构建下用户一个 size 参数即可 panic 内核
/// （DoS），release 下回绕为小值静默通过。溢出如实返回 None。
fn align_up_checked(v: u64, align: u64) -> Option<u64> {
    v.checked_add(align - 1).map(|x| x & !(align - 1))
}

/// 向上对齐到页（4KB）。
///
/// 仅限**内核内部已论证有界**的值（如页表遍历游标）；一切用户可控的
/// size/len 必须走 [`align_up_checked`] 并把 None 翻译为 InvalidParam。
fn align_up(v: u64, align: u64) -> u64 {
    (v + align - 1) & !(align - 1)
}

/// 构造只读页标志：保留 user / executable，清除 writable（COW 共享页用）。
///
/// 经抽象层 [`PageFlags`] 的查询/构造器逐位还原，不在本层手解裸位编码
/// （mm1.md MM6：架构语义归 arch 层所有）。
fn readonly_flags(flags: PageFlags) -> PageFlags {
    let mut f = PageFlags::empty();
    if flags.is_user() {
        f = f.user();
    }
    if flags.is_executable() {
        f = f.executable();
    }
    f
}

// ---- 全局"当前用户地址空间"（M1.3 按需分页的 #PF 入口）----
// M1 阶段以单地址空间简化处理；M2/M3 引入进程结构后改为 per-process 挂载。

/// 缺页处理函数类型（extern "C"，与 `arch_x86_64::interrupts::PageFaultHandler` 一致）。
type FaultHandlerFn = extern "C" fn(u64, u64) -> bool;

/// 当前活动用户地址空间的缺页处理器（函数指针，避免泛型静态）。
static CURRENT_PF_HANDLER: AtomicUsize = AtomicUsize::new(0);

/// 设置当前用户地址空间的缺页处理函数（M2/M3 前简化：全局唯一）。
pub fn set_page_fault_handler(f: FaultHandlerFn) {
    CURRENT_PF_HANDLER.store(f as usize, Ordering::SeqCst);
}

/// #PF 入口：转发给当前用户地址空间的 `handle_page_fault`。
///
/// extern "C" ABI 载体：第二参数是**架构不透明的原始错误码**（由中断链原样
/// 交付）。位解读发生在下游注册方的边界处（task/tests 各自包装为实现了
/// [`arch::PageFaultCode`] 的架构类型），本函数不做任何解码。
pub extern "C" fn page_fault_entry(vaddr: u64, error_code: u64) -> bool {
    let f = CURRENT_PF_HANDLER.load(Ordering::SeqCst);
    if f == 0 {
        return false;
    }
    let f: FaultHandlerFn = unsafe { core::mem::transmute(f) };
    f(vaddr, error_code)
}
