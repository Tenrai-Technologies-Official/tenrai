use super::*;

#[test]
fn brand_strings_lose_the_marketing() {
    for (brand, name) in [
        (
            "Intel(R) Core(TM) i9-9900K CPU @ 3.60GHz",
            "Intel Core i9-9900K",
        ),
        (
            "AMD Ryzen 9 5900X 12-Core Processor            ",
            "AMD Ryzen 9 5900X",
        ),
        (
            "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz",
            "Intel Xeon E5-2680 v4",
        ),
        (
            "AMD Ryzen Threadripper PRO 5995WX 64-Cores",
            "AMD Ryzen Threadripper PRO 5995WX",
        ),
        (
            "12th Gen Intel(R) Core(TM) i7-12700K",
            "12th Gen Intel Core i7-12700K",
        ),
    ] {
        assert_eq!(tidy(brand), name);
    }
}

#[test]
fn this_machine_names_its_cpu() {
    let model = model();
    println!("{model:?}");
    assert!(model.is_none_or(|name| !name.contains("(R)") && !name.is_empty()));
}
