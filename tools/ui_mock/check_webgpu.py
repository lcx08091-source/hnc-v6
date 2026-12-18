"""Compare the opt-in WGSL and WebGL paths of an offline preview.
python tools/ui_mock/check_webgpu.py full.html review/gpu --swiftshader

Use --swiftshader only for the local, trusted preview in a fresh test process.
It tests the renderer and device-loss recovery, not hardware frame rate.
Without the flag, a missing WebGPU adapter must leave WebGL operational.
"""
import argparse
from io import BytesIO
import json
from pathlib import Path
import shutil

import numpy as np
from PIL import Image
from playwright.sync_api import sync_playwright

from check_matrix import open_preview
from check_optics import frames, wait


def test(browser, args):
    page, errors = open_preview(browser, args.preview.read_text(encoding="utf-8"), scale=2)
    info = "HNCOptics.info"
    gl = f"{info}.path==='webgl' && {info}.windows>0"
    gpu = f"{info}.path==='webgpu' && {info}.windows>0"
    out = {"version": browser.version, "software_flag": args.swiftshader}
    page.evaluate("setStyle('liquid');setTheme('dark');setLgVariant('prism');HNCLab.probe('grid')")
    wait(page, gl, 20)
    page.wait_for_timeout(950)

    def snap(name):
        frames(page)
        data = page.screenshot(path=args.out / (name + ".png"))
        out[name] = page.evaluate(info)
        with Image.open(BytesIO(data)) as image:
            return np.asarray(image.convert("RGB"), dtype=np.int16)

    # Hold an initialization result until after the operator switches back.
    # The superseded renderer must be released without replacing the canvas.
    if page.evaluate("!!navigator.gpu"):
        page.evaluate("""() => {
            const factory=Hyalite.createGPU;
            Hyalite.createGPU=()=>new Promise(resolve=>{
                Hyalite.createGPU=factory;
                window.finishLate=()=>resolve({destroy(){window.discarded=true}});
            });
            window.firstCanvas=document.querySelector('#hnc-optics');
            HNCOptics.mode('gpu');
        }""")
        wait(page, "!!window.finishLate")
        page.evaluate("HNCOptics.mode('auto');window.finishLate()")
        wait(page, "!!window.discarded")
        assert page.evaluate(f"({gl}) && document.querySelector('#hnc-optics')===firstCanvas")
        out['cancelled'] = page.evaluate(info)
    # Refuse one allocation and explicitly retry without reloading.
    page.evaluate("""() => {
      HNCOptics.mode('lite');
      const target=HTMLCanvasElement.prototype, original=target.getContext;
      target.getContext=function(type,...args){
        if(type!=='webgl2')return original.call(this,type,...args);
        target.getContext=original;
        window.refused=true;
        return null;
      };
      HNCOptics.mode('auto');
    }""")
    wait(page,"window.refused && HNCOptics.info.path==='native'")
    page.evaluate("HNCOptics.mode('auto')")
    wait(page,gl,20)
    # Switching while WebGL is lost must not leak a hidden canvas with the
    # same id. Leave the extension in the lost state during initialization.
    page.evaluate("""() => {
        window.retired=document.querySelector('#hnc-optics');
        retired.getContext('webgl2').getExtension('WEBGL_lose_context').loseContext();
    }""")
    wait(page, "retired.hidden && HNCOptics.info.path==='native'")
    page.evaluate("HNCOptics.mode('gpu')")
    wait(page, f"({gpu}) || ({gl} && {info}.gpuStatus.includes('回退'))", 25)
    assert page.evaluate("!retired.isConnected && document.querySelectorAll('#hnc-optics').length===1")
    out["switched_while_lost"] = page.evaluate(info)
    page.evaluate("setLowFx(true,true)")
    assert page.evaluate("!HNCOptics.info.gpuStatus && HNCOptics.info.path==='off' && !document.querySelector('#hnc-optics')")
    page.evaluate("HNCOptics.mode('auto');setLowFx(false,true)")
    wait(page, gl, 20)
    page.wait_for_timeout(500)
    reference = snap("webgl")
    # Retain only the device returned to the real production engine. Calling
    # destroy from the harness reproduces asynchronous device loss.
    page.evaluate("""() => {
        if (window.GPUAdapter) {
            const request=GPUAdapter.prototype.requestDevice;
            GPUAdapter.prototype.requestDevice=async function(...args) {
                const device=await request.apply(this,args);
                window.testDevice=device;
                return device;
            };
        }
        HNCOptics.mode('gpu');
    }""")
    wait(page, f"({gpu}) || ({gl} && {info}.gpuStatus.includes('回退'))", 25)
    if not page.evaluate(gpu):
        out["fallback"] = page.evaluate(info)
        assert not args.swiftshader, out
        assert not page.evaluate("!!window.testDevice"), out
        assert not errors, errors
        print("PASS no adapter, WebGL fallback", flush=True)
        return out

    rendered = snap("webgpu")
    mae = float(np.abs(reference-rendered).mean())
    assert mae < 4 and out["webgpu"]["windows"] == out["webgl"]["windows"], (mae, out)
    out["mean_abs_channel_difference"] = round(mae, 4)
    if page.evaluate("document.documentElement.dataset.layout==='focus' && document.documentElement.dataset.lgScope==='controls'"):
        # Only fixed header controls use the GPU in this layout. Scrolling
        # beneath them must hit the cache. Then move the real roster window.
        page.evaluate("document.querySelector('.page.on').scrollTop=130")
        frames(page)
        assert page.evaluate("$('#p-devices').scrollTop===130")
        assert page.evaluate(info+'.draws') == out["webgpu"]["draws"]
        page.evaluate("()=>{$('#p-devices').scrollTop=0; setLgScope('full')}")
        wait(page, "!!document.querySelector('.focus-roster[data-refract]')",20)
        snap("full")
    baseline = out.get("full",out["webgpu"])
    page.evaluate("document.querySelector('.page.on').scrollTop=130")
    wait(page, f"({gpu}) && {info}.draws>{baseline['draws']} && {info}.quality===1", 20)
    snap("moved")
    assert out["moved"]["uploads"] == out["webgpu"]["uploads"]
    page.evaluate("window.testDevice.destroy()")
    wait(page, f"({gl}) && {info}.gpuStatus.includes('回退')", 25)
    snap("restored")
    assert page.locator("#hnc-optics").count() == 1
    assert not errors, errors
    print("PASS WebGPU grid, motion, device loss, WebGL restoration", out["mean_abs_channel_difference"])
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("preview", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--swiftshader", action="store_true")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    flags = ["--disable-dev-shm-usage"]
    if args.swiftshader:
        flags.extend(["--enable-unsafe-webgpu", "--use-angle=swiftshader",
                      "--enable-features=Vulkan", "--use-vulkan=swiftshader"])
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=shutil.which("chromium"), args=flags)
        report = test(browser, args)
        browser.close()
    (args.out / "metrics.json").write_text(json.dumps(report, indent=2, ensure_ascii=False)+"\n")
