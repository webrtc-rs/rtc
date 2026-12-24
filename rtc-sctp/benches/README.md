### Benchmark Results

One iteration transfers 1 MiB between two endpoints in memory, in messages of the length in the name.

Apple M5 Pro 48 GB MacOS 27.3

```
cargo bench --package rtc-sctp --bench bench
Benchmark Transfer/128  time:   [2.4593 ms 2.4862 ms 2.5169 ms]
                        thrpt:  [397.32 MiB/s 402.22 MiB/s 406.61 MiB/s]
Benchmark Transfer/1024 time:   [500.03 µs 500.49 µs 501.00 µs]
                        thrpt:  [1.9492 GiB/s 1.9512 GiB/s 1.9530 GiB/s]
Benchmark Transfer/16384
                        time:   [454.09 µs 455.64 µs 457.29 µs]
                        thrpt:  [2.1356 GiB/s 2.1433 GiB/s 2.1506 GiB/s]
```
