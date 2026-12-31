"""Makes the ODEX files of a system image again, with the compiler and framework in that image, and
counts the ones that come out byte for byte. See REPORT.md.

It runs in an image of go-dex's harness (arm64, of the API level of the files or near), for a C
library that the compiler can start on:

    docker run --rm --network none -v SYSTEM:/fw:ro -v $PWD/spike/approx:/t:ro -v OUT:/out \\
        --entrypoint python3 go-dex-android:35 -I /t/odex.py

/fw has the files: system/{apex,app,priv-app,framework}, system_ext/framework, and in extra/apex the
jars of APEXes from other partitions. Of system/framework/arm*/boot*.vdex, links. In /out are put
those that differ."""

import glob, os, re, shutil, struct, subprocess, sys, time, zipfile


def names(path):
    """What a harness script defines, without running it."""
    out = {"__name__": "harness"}
    exec(open(path).read().rsplit("\nmain()", 1)[0], out)
    return out


FW = "/fw/"
unpack, harness = names("/harness/unpack.py"), names("/harness/compile.py")


def install():
    """Puts the image's own compiler and class path in place of the harness's."""
    tmp = unpack["TMP"]
    os.makedirs(tmp, exist_ok=True)
    for path in sorted(glob.glob(FW + "system/apex/*apex")):
        z = zipfile.ZipFile(path)
        if "original_apex" in z.namelist():
            z = zipfile.ZipFile(z.extract("original_apex", tmp))
        m = z.read("apex_manifest.pb")
        name = m[2 : 2 + m[1]].decode()
        if name in ("com.android.runtime", "com.android.tzdata"):
            continue  # the harness's, which its other libraries go with
        payload, out = z.extract("apex_payload.img", tmp), "/apex/" + name
        if name in ("com.android.art", "com.android.i18n"):
            shutil.rmtree(out, ignore_errors=True)
            unpack["tree"](payload, None, out)
        else:
            shutil.rmtree(out + "/javalib", ignore_errors=True)
            os.makedirs(out, exist_ok=True)
            unpack["run"]("debugfs", "-R", "rdump /javalib " + out, payload)
    shutil.rmtree("/system/framework")
    for d in "system/framework", "system/app", "system/priv-app", "system/etc", "system_ext", "extra/apex":
        if os.path.isdir(FW + d):
            shutil.copytree(FW + d, "/" + d.removeprefix("extra/"), dirs_exist_ok=True)


def command(path, b, out):
    """The compiler's arguments, all of which the file has."""
    j = b.find(b"oat\n")
    isa, _, _, dexes = struct.unpack_from("<4I", b, j + 12)
    head = b[j : j + 60000]

    def value(k):
        m = re.search(b"\0" + k.encode() + b"\0([^\0]*)\0", head)
        return m[1].decode() if m else ""

    size = struct.unpack_from("<I", b, j + dexes)[0]
    dex = b[j + dexes + 4 :][:size].decode()
    # Without the checksums, and the DEX files after the first of each.
    context = re.sub(r"\*\d+", "", re.sub(r":?[^:\[\]]*![^:\[\]]*", "", value("classpath")))
    args = [
        glob.glob("/apex/*/bin/dex2oat64")[0],
        "--dex-file=" + dex,
        "--dex-location=" + dex,
        "--oat-file=" + out,
        "--android-root=/system",
        "--instruction-set=" + {1: "arm", 2: "arm64", 3: "arm"}[isa],
        "--instruction-set-variant=generic",
        "--instruction-set-features=default",
        "--compiler-filter=" + value("compiler-filter"),
        "--compilation-reason=" + value("compilation-reason"),
        "--class-loader-context=" + context,
        "--boot-image=/system/framework/boot.art:/system/framework/boot-framework-adservices.art",
        *("--runtime-arg", "-Xbootclasspath:" + value("bootclasspath")),
        *("--runtime-arg", "-Xgc:" + ("CC" if value("concurrent-copying") == "true" else "CMC")),
        # What the platform's build gives, and no file says.
        "--no-generate-debug-info",
        "--generate-mini-debug-info",
        "--generate-build-id",
        "--force-determinism",
        "--no-inline-from=core-oj.jar",
        "--copy-dex-files=false",
        "--avoid-storing-invocation",
        "-j4",
    ]
    if os.path.exists(path[:-5] + ".art"):
        args += ["--app-image-file=" + out[:-5] + ".art", "--image-format=lz4"]
    if "profile" in value("compiler-filter") and os.path.exists(dex + ".prof"):
        args.append("--profile-file=" + dex + ".prof")
    return args


def read(path):
    if not os.path.exists(path):
        return None
    with open(path, "rb") as f:
        return f.read()


def main():
    install()
    harness["listen"]()
    harness["properties"]()
    os.makedirs("/data/dalvik-cache/arm64", exist_ok=True)
    env = harness["environment"]()
    files, exact, vdex, size, same, start = 0, 0, 0, 0, 0, time.time()
    for path in sorted(glob.glob(FW + "system/**/*.odex", recursive=True)):
        want = read(path)
        shutil.rmtree("/work", ignore_errors=True)
        os.makedirs("/work")
        # The output's name is in the output, as the last string before the section names.
        name = re.search(rb"\0oatdata\0.*?\0([^\0]+\.odex)\0", want, re.S)
        out = "/work/" + (name[1].decode() if name else "package.odex")
        p = subprocess.run(command(path, want, out), env=env, capture_output=True, text=True)
        got = read(out)
        files += 1
        size += len(want)
        vdex += read(out[:-5] + ".vdex") == read(path[:-5] + ".vdex")
        if got == want:
            exact += 1
            same += len(want)
            continue
        print("differs:", path[len(FW) :], len(want), len(got or b""), "" if got else p.stderr[-300:], flush=True)
        if got:
            with open("/out/" + path[len(FW) :].replace("/", "_"), "wb") as f:
                f.write(got)
    print(f"{exact} of {files} exact, {same} of {size} bytes; {vdex} VDEX files; {time.time() - start:.0f} s")


main()
