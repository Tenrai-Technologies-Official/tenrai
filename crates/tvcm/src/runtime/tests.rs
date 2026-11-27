use super::*;

#[test]
fn ids_are_exact_and_versioned() {
    assert_eq!("AIVM-Q8-1".parse(), Ok(RuntimeId::AivmQ8V1));
    assert_eq!(
        "aivm-q8-1".parse::<RuntimeId>(),
        Err(RuntimeError::UnknownRuntime)
    );
    assert_eq!(
        "AIVM-Q8-X".parse::<RuntimeId>(),
        Err(RuntimeError::UnknownRuntime)
    );
}

#[test]
fn registry_only_dispatches_the_enabled_profile() {
    assert_eq!(
        RuntimeRegistry::dispatch(RuntimeId::AivmQ8V1),
        Ok(RuntimeDispatch::AivmQ8V1)
    );
    for id in RuntimeId::ALL {
        if id != RuntimeId::AivmQ8V1 {
            assert_eq!(
                RuntimeRegistry::dispatch(id),
                Err(RuntimeError::DisabledRuntime(id))
            );
        }
    }
}
