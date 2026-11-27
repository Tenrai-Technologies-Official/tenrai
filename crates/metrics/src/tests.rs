use super::*;
use std::time::Duration;

#[test]
fn families_carry_help_type_and_escaped_labels() {
    let mut out = Exposition::new();
    out.counter("demo_requests_total", "Requests answered\nso far", 7)
        .family(
            "demo_temperature_celsius",
            Kind::Gauge,
            "Device temperature",
        )
        .sample(
            "demo_temperature_celsius",
            &[("device", "0"), ("name", "GPU \"A\" \\ 1\nx")],
            61.5,
        );
    assert_eq!(
        out.finish(),
        "# HELP demo_requests_total Requests answered\\nso far\n\
         # TYPE demo_requests_total counter\n\
         demo_requests_total 7\n\
         # HELP demo_temperature_celsius Device temperature\n\
         # TYPE demo_temperature_celsius gauge\n\
         demo_temperature_celsius{device=\"0\",name=\"GPU \\\"A\\\" \\\\ 1\\nx\"} 61.5\n"
    );
}

#[test]
fn special_floats_use_the_prometheus_spelling() {
    let mut out = Exposition::new();
    out.sample("a", &[], f64::NAN)
        .sample("b", &[], f64::INFINITY)
        .sample("c", &[], f64::NEG_INFINITY)
        .sample("d", &[], true)
        .sample("e", &[], 18_446_744_073_709_551_615_u64)
        .sample("f", &[], -0.0);
    assert_eq!(
        out.finish(),
        "a NaN\nb +Inf\nc -Inf\nd 1\ne 18446744073709551615\nf 0\n"
    );
}

#[test]
fn histogram_buckets_are_cumulative_and_end_in_inf() {
    static BOUNDS: [f64; 3] = [0.1, 0.5, 2.0];
    let histogram = Histogram::new(&BOUNDS);
    for millis in [50, 80, 300, 1_500, 9_000] {
        histogram.observe(Duration::from_millis(millis));
    }
    let mut out = Exposition::new();
    out.family("demo_seconds", Kind::Histogram, "Step time")
        .buckets("demo_seconds", &[("step", "build")], &histogram);
    assert_eq!(
        out.finish(),
        "# HELP demo_seconds Step time\n\
         # TYPE demo_seconds histogram\n\
         demo_seconds_bucket{step=\"build\",le=\"0.1\"} 2\n\
         demo_seconds_bucket{step=\"build\",le=\"0.5\"} 3\n\
         demo_seconds_bucket{step=\"build\",le=\"2\"} 4\n\
         demo_seconds_bucket{step=\"build\",le=\"+Inf\"} 5\n\
         demo_seconds_sum{step=\"build\"} 10.93\n\
         demo_seconds_count{step=\"build\"} 5\n"
    );
}

#[tokio::test]
async fn the_listener_answers_metrics_and_nothing_else() {
    let address = serve("127.0.0.1:0".parse().unwrap(), || "demo_up 1\n".to_owned())
        .await
        .unwrap();
    let metrics = get(address, "/metrics").await;
    assert!(metrics.starts_with("HTTP/1.1 200"), "{metrics}");
    assert!(metrics.contains(CONTENT_TYPE), "{metrics}");
    assert!(metrics.ends_with("demo_up 1\n"), "{metrics}");
    assert!(get(address, "/").await.starts_with("HTTP/1.1 404"));
    assert!(get(address, "/v1/stats").await.starts_with("HTTP/1.1 404"));
}

async fn get(address: std::net::SocketAddr, path: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    answer
}
