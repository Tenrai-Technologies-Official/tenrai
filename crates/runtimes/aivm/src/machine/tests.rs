use super::*;
#[test]
fn execution_is_integer_only_and_replayable() {
    let program = [
        Instruction {
            opcode: Opcode::Const,
            dst: 0,
            src0: 0,
            src1: 0,
            imm0: -3,
            imm1: 0,
        },
        Instruction {
            opcode: Opcode::Relu,
            dst: 1,
            src0: 0,
            src1: 0,
            imm0: 0,
            imm1: 0,
        },
        Instruction {
            opcode: Opcode::Halt,
            dst: 0,
            src0: 0,
            src1: 0,
            imm0: 0,
            imm1: 0,
        },
    ];
    let one = execute(&program).unwrap();
    let two = execute(&program).unwrap();
    assert_eq!(one.registers[1], 0);
    assert_eq!(one.trace, two.trace);
}
