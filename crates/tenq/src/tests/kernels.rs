use crate::kernels::*;
use crate::tenq::*;

fn eseed() -> [u8; 64] {
    epoch_seed(PROFILE_PROD2G, &[0x21; 48], 3).unwrap()
}

#[test]
fn the_epoch_sources_carry_every_template_op() {
    let es = eseed();
    for source in [cuda_source(&es), opencl_source(&es)] {
        assert!(!source.contains("#include"));
        assert_eq!(
            source.matches("R[").count(),
            TEMPLATES * TEMPLATE_OPS * 4,
            "destination, x, y and z of every op"
        );
        assert!(source.contains("TENQ_TEMPLATES(r, salt, tpl)"));
    }
    let wgsl = wgsl_templates(&es);
    assert_eq!(wgsl.matches("tenq_op_").count(), TEMPLATES * TEMPLATE_OPS);
    assert_eq!(wgsl.matches("case ").count(), TEMPLATES);
}

#[test]
fn the_generated_ops_follow_the_reference_templates() {
    let es = eseed();
    let first = templates(&es)[0][0];
    let line = format!(
        "R[{}] = tenq_op_{}(R[{}], R[{}], R[{}], 0x{:08x}u ^ (SALT), {}u);",
        first.dst, first.op, first.dst, first.a, first.b, first.imm, first.rot
    );
    assert!(c_templates(&es).contains(&line));
    let other = epoch_seed(PROFILE_PROD2G, &[0x21; 48], 4).unwrap();
    assert_ne!(c_templates(&es), c_templates(&other));
}
