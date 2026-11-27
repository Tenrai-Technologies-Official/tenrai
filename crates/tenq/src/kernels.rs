use crate::tenq::{TEMPLATE_OPS, TEMPLATES, templates};
use std::fmt::Write;

pub const CUDA: &str = include_str!("../kernels/tenq_cuda.cu");
pub const OPENCL: &str = include_str!("../kernels/tenq_opencl.cl");

const TEMPLATES_INCLUDE: &str = "#include \"tenq_templates.h\"";

/// The CUDA kernel of the epoch with seed `eseed`.
pub fn cuda_source(eseed: &[u8; 64]) -> String {
    CUDA.replace(TEMPLATES_INCLUDE, &c_templates(eseed))
}

/// The OpenCL kernel of the epoch with seed `eseed`.
pub fn opencl_source(eseed: &[u8; 64]) -> String {
    OPENCL.replace(TEMPLATES_INCLUDE, &c_templates(eseed))
}

/// The epoch's round templates as the `TENQ_TEMPLATES(R, SALT, TPL)` switch of the CUDA and OpenCL kernels.
pub fn c_templates(eseed: &[u8; 64]) -> String {
    let mut out = String::from("#define TENQ_TEMPLATES(R, SALT, TPL) \\\n    switch (TPL) { \\\n");
    for (i, tpl) in templates(eseed).iter().enumerate() {
        let _ = writeln!(out, "    case {i}: \\");
        for ins in tpl {
            let _ = writeln!(
                out,
                "        R[{}] = tenq_op_{}(R[{}], R[{}], R[{}], 0x{:08x}u ^ (SALT), {}u); \\",
                ins.dst, ins.op, ins.dst, ins.a, ins.b, ins.imm, ins.rot
            );
        }
        out.push_str("        break; \\\n");
    }
    out.push_str("    }\n");
    out
}

/// The same templates as the WGSL function `round_ops(tpl, salt)` of the WebGPU shader.
pub fn wgsl_templates(eseed: &[u8; 64]) -> String {
    let mut out = String::from("fn round_ops(tpl: u32, salt: u32) {\n    switch tpl {\n");
    for (i, tpl) in templates(eseed).iter().enumerate() {
        let _ = writeln!(out, "        case {i}u: {{");
        for ins in tpl {
            let _ = writeln!(
                out,
                "            r[{}] = tenq_op_{}(r[{}], r[{}], r[{}], 0x{:08x}u ^ salt, {}u);",
                ins.dst, ins.op, ins.dst, ins.a, ins.b, ins.imm, ins.rot
            );
        }
        out.push_str("        }\n");
    }
    out.push_str("        default: {}\n    }\n}\n");
    debug_assert_eq!(out.matches("tenq_op_").count(), TEMPLATES * TEMPLATE_OPS);
    out
}
