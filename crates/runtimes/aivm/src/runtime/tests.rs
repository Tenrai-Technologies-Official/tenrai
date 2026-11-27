use super::*;
use crate::Opcode;

fn halt_program() -> [Instruction; 1] {
    [Instruction {
        opcode: Opcode::Halt,
        dst: 0,
        src0: 0,
        src1: 0,
        imm0: 0,
        imm1: 0,
    }]
}

#[test]
fn disabled_profile_cannot_execute_a_program() {
    assert_eq!(
        execute_for_runtime(RuntimeId::WasmV1, &halt_program()),
        Err(RuntimeExecutionError::Runtime(
            RuntimeError::DisabledRuntime(RuntimeId::WasmV1)
        ))
    );
}

#[test]
fn enabled_profile_keeps_the_existing_instruction_bound() {
    assert!(execute_for_runtime(RuntimeId::AivmQ8V1, &halt_program()).is_ok());
}
