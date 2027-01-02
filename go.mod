module github.com/W-Floyd/go-reassemble

go 1.27.4

require (
	github.com/W-Floyd/go-deflate v0.0.0-20270102080719-1c87c199ef99
	github.com/W-Floyd/go-dex v0.0.0-20261231183126-40a73022248f
	github.com/W-Floyd/go-exfat v0.0.0-20261231224148-9f7cab082950
	github.com/W-Floyd/go-ext4 v0.0.0-20270101030333-bb2e89f5ca5e
	github.com/W-Floyd/go-fat v0.0.0-20261231224148-06155cd4fa32
	github.com/W-Floyd/go-lz4 v0.0.0-20270102082904-f718f9c90fad
	github.com/W-Floyd/go-lzma v0.0.0-20270102072506-87858c87ce20
	github.com/W-Floyd/go-lzo v0.0.0-20270102075116-584aa8f167b4
	github.com/W-Floyd/go-lzx v0.0.0-20270102073141-b8a37bd63fb6
	github.com/W-Floyd/go-parttable v0.0.0-20270101043339-647c6560584b
	github.com/W-Floyd/go-rankflate v0.0.0-20261223032618-4861958d84eb
	github.com/W-Floyd/go-rapidgzip v0.0.0-20261222155557-ce0d7be6c366
	github.com/W-Floyd/go-squashfs v0.0.0
	github.com/W-Floyd/go-zstd v0.0.0-20270102084624-8ada6d71d5aa
	github.com/cespare/xxhash/v2 v2.3.0
	github.com/danielgtaylor/huma/v2 v2.41.0
	github.com/glaslos/ssdeep v1.2.0
	github.com/glaslos/tlsh v0.4.0
	github.com/hanwen/go-fuse/v2 v2.12.1
	github.com/klauspost/compress v1.21.0
	github.com/minio/md5-simd v1.1.2
	github.com/spf13/cobra v1.10.2
	github.com/spf13/pflag v1.1.0
	github.com/spf13/viper v1.21.0
	github.com/zeebo/blake3 v0.3.0
	go.etcd.io/bbolt v1.5.1
	golang.org/x/sync v0.25.0
	golang.org/x/sys v0.51.0
	lukechampine.com/blake3 v1.5.3
	modernc.org/libc v1.80.1
	modernc.org/sqlite v1.64.0
)

require (
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/fsnotify/fsnotify v1.9.0 // indirect
	github.com/go-viper/mapstructure/v2 v2.4.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/klauspost/cpuid/v2 v2.4.2 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.1.0 // indirect
	github.com/pelletier/go-toml/v2 v2.4.3 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	github.com/sagikazarmark/locafero v0.11.0 // indirect
	github.com/sourcegraph/conc v0.3.1-0.20240121214520-5f936abd7ae8 // indirect
	github.com/spf13/afero v1.15.0 // indirect
	github.com/spf13/cast v1.10.0 // indirect
	github.com/subosito/gotenv v1.6.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/text v0.44.0 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
)

replace github.com/W-Floyd/go-squashfs => ../go-squashfs
