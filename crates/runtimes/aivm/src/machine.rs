use crate::requantize_i8;
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const REGISTER_COUNT: usize = 16;
pub const MAX_INSTRUCTIONS: usize = 4_096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Opcode {
    Const,
    Add,
    Sub,
    Mul,
    Relu,
    Requant,
    Halt,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Instruction {
    pub opcode: Opcode,
    pub dst: u8,
    pub src0: u8,
    pub src1: u8,
    pub imm0: i64,
    pub imm1: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Machine {
    pub registers: [i64; REGISTER_COUNT],
    pub pc: usize,
    pub halted: bool,
    pub trace: Vec<Hash384>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MachineError {
    #[error("program exceeds the deterministic instruction bound")]
    ProgramTooLarge,
    #[error("register index is out of range")]
    Register,
    #[error("integer arithmetic overflow")]
    Overflow,
    #[error("invalid rounding denominator")]
    InvalidDenominator,
    #[error("program reached its end without HALT")]
    MissingHalt,
}

pub fn execute(program: &[Instruction]) -> Result<Machine, MachineError> {
    if program.len() > MAX_INSTRUCTIONS {
        return Err(MachineError::ProgramTooLarge);
    }
    let mut machine = Machine {
        registers: [0; REGISTER_COUNT],
        pc: 0,
        halted: false,
        trace: vec![state_hash(0, &[0; REGISTER_COUNT], false)],
    };
    while !machine.halted {
        let instruction = *program.get(machine.pc).ok_or(MachineError::MissingHalt)?;
        execute_one(&mut machine, instruction)?;
        machine
            .trace
            .push(state_hash(machine.pc, &machine.registers, machine.halted));
    }
    Ok(machine)
}

fn execute_one(machine: &mut Machine, instruction: Instruction) -> Result<(), MachineError> {
    let dst = register(instruction.dst)?;
    let src0 = register(instruction.src0)?;
    let src1 = register(instruction.src1)?;
    match instruction.opcode {
        Opcode::Const => machine.registers[dst] = instruction.imm0,
        Opcode::Add => {
            machine.registers[dst] = machine.registers[src0]
                .checked_add(machine.registers[src1])
                .ok_or(MachineError::Overflow)?
        }
        Opcode::Sub => {
            machine.registers[dst] = machine.registers[src0]
                .checked_sub(machine.registers[src1])
                .ok_or(MachineError::Overflow)?
        }
        Opcode::Mul => {
            machine.registers[dst] = i128::from(machine.registers[src0])
                .checked_mul(i128::from(machine.registers[src1]))
                .ok_or(MachineError::Overflow)?
                .try_into()
                .map_err(|_| MachineError::Overflow)?
        }
        Opcode::Relu => machine.registers[dst] = machine.registers[src0].max(0),
        Opcode::Requant => {
            machine.registers[dst] = i64::from(requantize_i8(
                machine.registers[src0],
                instruction.imm0,
                instruction.imm1,
            )?)
        }
        Opcode::Halt => machine.halted = true,
    }
    machine.pc = machine.pc.checked_add(1).ok_or(MachineError::Overflow)?;
    Ok(())
}

fn register(value: u8) -> Result<usize, MachineError> {
    let value = usize::from(value);
    if value < REGISTER_COUNT {
        Ok(value)
    } else {
        Err(MachineError::Register)
    }
}

fn state_hash(pc: usize, registers: &[i64; REGISTER_COUNT], halted: bool) -> Hash384 {
    let pc = (pc as u64).to_le_bytes(); // Bounded by MAX_INSTRUCTIONS.
    let mut encoded = Vec::with_capacity(8 + REGISTER_COUNT * 8 + 1);
    encoded.extend_from_slice(&pc);
    for value in registers {
        encoded.extend_from_slice(&value.to_le_bytes());
    }
    encoded.push(u8::from(halted));
    sha384_domain_hash(b"TRAI/AIVM/STATE/1", &[&encoded])
}

#[cfg(test)]
mod tests;
