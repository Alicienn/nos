//! Nano-services and reactive re-deploy (kickers) engine.
//!
//! Implements the project's public nano-service compatibility contract:
//! - Plan outlines and service behavior trees parsed from YANG extensions ([`model`]);
//! - Operational plan state, zombies, and CLI/data-tree rendering ([`plan`]);
//! - Data kickers indexed by path prefix with trigger coalescing and anti-loop guards ([`kicker`]);
//! - Post-commit side-effect queue with `sync` waiting and retry ([`side_effect`]);
//! - Forward progression, reverse-order back-tracking, per-(instance, component, state) FASTMAP
//!   memory, zombie actions, and per-state dry-run previews ([`engine`]).

pub mod engine;
pub mod kicker;
pub mod model;
pub mod plan;
pub mod side_effect;

pub use engine::{
    ExternalNanoCallback, NanoCallbackContext, NanoCallbackRegistry, NanoCallbackResult, NanoClock,
    NanoEngine, NanoEngineSnapshot, NanoEvalOutput, NanoStateCallback, ReactiveOutcome,
};
pub use kicker::{DataKicker, KickerPhase, KickerRegistry, ReactiveLoopGuard};
pub use model::{
    BehaviorNode, BehaviorTree, ComponentTypeSpec, MonitorSpec, NanoModelRegistry, PlanOutline,
    PostActionSpec, PreCondition, StateSpec, StateTransition, extract_nano_models,
};
pub use plan::{
    NanoAlarm, NanoPlan, NanoStatePreview, NanoTransitionPhase, PlanComponentEntry, PlanStateEntry,
    PlanStatus, PostActionStatus, ZombieAction, ZombieService,
};
pub use side_effect::{
    PostActionExecutor, SideEffectItem, SideEffectOutcome, SideEffectQueue, SideEffectStatus,
};
