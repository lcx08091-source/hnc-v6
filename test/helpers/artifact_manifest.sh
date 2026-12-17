#!/bin/sh
# 两个 ZIP 夹具共用正式验收清单。编译产物可在夹具中构造，前端源码只能来自仓库。
artifact_fixture_manifest() (
    cd "$1" || exit 1
    required=$(sed -n 's/^for req in \(.*\); do$/\1/p' bin/artifact_sanity_check.sh | head -1)
    preflight=$(sed -n 's/^for f in \(webroot\/.*\); do$/\1/p' bin/ci_preflight.sh | head -1)
    case " $required " in
        *" LICENSE "*) ;;
        *) echo "Cannot read required artifact files or missing LICENSE" >&2; exit 1 ;;
    esac
    for file in webroot/index.html webroot/json-health.html webroot/hyalite.js webroot/LICENSE-hyalite \
                webroot/css/*.css webroot/js/*.js; do
        case " $required " in
            *" $file "*) ;;
            *) echo "artifact_sanity_check.sh omits $file" >&2; exit 1 ;;
        esac
        case " $preflight " in
            *" $file "*) ;;
            *) echo "ci_preflight.sh omits $file" >&2; exit 1 ;;
        esac
    done
    # 反向检查也很重要。清单中已删除的文件不能靠写入同名空壳通过。
    for file in $required $preflight; do
        case "$file" in
            webroot/*) [ -s "$file" ] || { echo "Missing or empty WebUI asset: $file" >&2; exit 1; } ;;
        esac
    done
    printf '%s\n' "$required"
)
