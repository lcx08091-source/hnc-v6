"""Wallpaper, label contrast and scroll-edge regression test for the offline HTML.

python tools/ui_mock/check_wallpaper.py preview.html output_directory
"""
import argparse
import json
from pathlib import Path

from playwright.sync_api import sync_playwright

from check_matrix import launch, open_preview
from check_optics import frames, wait


# A narrow white stripe behind the brand disappears under deep blur.
# A different bright band moves under the same label on rotation. The
# coloured bars make a one-pixel registration error at the edge visible.
IMPORT = """async next => {
  const image = document.createElement('canvas');
  image.width = 780; image.height = 1688;
  const ctx = image.getContext('2d');
  ctx.scale(2, 2);
  ctx.fillStyle = '#080808'; ctx.fillRect(0, 0, 390, 844);
  ctx.fillStyle = '#fff'; ctx.fillRect(0, 21, 390, 31);
  ctx.fillStyle = '#dedede'; ctx.fillRect(0, 314, 390, 216);
  // A translated, offscreen title would incorrectly sample the leftmost
  // column instead of the pale field behind its final position.
  ctx.fillStyle = '#080808'; ctx.fillRect(0, 314, 16, 216);
  for (let x = 0; x < 390; x += 24) {
    ctx.fillStyle = '#ffd429'; ctx.fillRect(x, 62, 8, 138);
    ctx.fillStyle = '#004fdd'; ctx.fillRect(x + 12, 62, 8, 138);
  }
  const input = document.querySelector('#wp-file');
  const upload = (blob, name) => {
    const data = new DataTransfer();
    data.items.add(new File([blob], name, {type:'image/png'}));
    input.files = data.files;
    input.dispatchEvent(new Event('change', {bubbles:true}));
  };
  const blob = await new Promise(resolve => image.toBlob(resolve));
  let second;
  if (next === 'replace') {
    image.width = 128; image.height = 64;
    ctx.fillStyle = '#0bb693'; ctx.fillRect(0,0,image.width,image.height);
    second = await new Promise(resolve => image.toBlob(resolve));
  }
  // Both selections happen in the same task, before either blob loads.
  upload(blob, 'stripes.png');
  if (next === 'remove') HNCLab.probe('none');
  if (second) upload(second, 'small.png');
}"""


# Keep a different, valid custom image in storage while the selected id is
# "none". Either half of an interrupted two-key write must survive unchanged.
STORAGE = """async mode => {
  const upload = """ + IMPORT + """;
  HNCLab.probe('none');
  const store = window.localStorage, descriptor = Object.getOwnPropertyDescriptor(window,'localStorage');
  const review = window.__HNC_MOCK_META?.reviewId;
  const prefix = review ? 'hnc-review-' + review + '.' : '';
  const id = prefix + 'hnc6.wp_id', custom = prefix + 'hnc6.wp_custom';
  const oldId = store.getItem(id), oldImage = store.getItem(custom);
  if (oldId !== 'none' || !oldImage) throw Error('Missing saved wallpaper for rollback check');
  const save = Storage.prototype.setItem, encode = HTMLCanvasElement.prototype.toDataURL;
  const sizes = [];
  const visible = () => S.wpId === 'custom' && S.wpCustom && document.documentElement.hasAttribute('data-wp-ready')
    && [...document.querySelectorAll('.wp-img')].some(el =>
      el.style.opacity === '1' && el.style.backgroundImage.includes(S.wpCustom));
  try {
    HTMLCanvasElement.prototype.toDataURL = function(type, ...args) {
      if (type === 'image/webp') sizes.push(Math.max(this.width, this.height));
      return encode.call(this,type,...args);
    };
    if (mode === 'denied') {
      Object.defineProperty(window,'localStorage',{configurable:true, get() {
        throw new DOMException('Storage disabled','SecurityError');
      }});
    } else {
      Storage.prototype.setItem = function(key, value) {
        if (this === store) {
          const imageWrite = key === custom && value !== oldImage;
          if ((mode === 'quota' && imageWrite) ||
              (mode === 'partial' && key === id && value !== oldId) ||
              (mode === 'retry' && imageWrite && sizes.length === 1)) {
            throw new DOMException('Storage full','QuotaExceededError');
          }
        }
        return save.call(this,key,value);
      };
    }
    await upload();
    const deadline = performance.now() + 5000;
    while (!visible() && performance.now() < deadline) await new Promise(requestAnimationFrame);
    const im = new Image();
    if (S.wpCustom) { im.src = S.wpCustom; await im.decode(); }
    const result = {encodes:sizes, displayed:!!visible(), size:Math.max(im.width, im.height),
                    originalId:store.getItem(id) === oldId, originalImage:store.getItem(custom) === oldImage,
                    saved:store.getItem(id) === 'custom' && store.getItem(custom) === S.wpCustom};
    if (mode !== 'retry') {
      // Even after storage recovers, selecting a temporary image again
      // must not persist an id pointing to the old file.
      Object.defineProperty(window,'localStorage',descriptor);
      Storage.prototype.setItem = save;
      HNCLab.probe('none');
      HNCLab.probe('custom');
      result.reselectSafe = store.getItem(id) === oldId && store.getItem(custom) === oldImage;
    }
    return result;
  } finally {
    Object.defineProperty(window,'localStorage',descriptor);
    Storage.prototype.setItem = save;
    HTMLCanvasElement.prototype.toDataURL = encode;
    // Reset the backing store even if the current build failed this case.
    store.setItem(id,oldId); store.setItem(custom,oldImage);
  }
}"""


# Decode the visible layer independently. Comparing the translucent edge
# to the original upload would miss both stale cache entries and bad crops.
MEASURE = """async () => {
  const one = s => document.querySelector(s), root = document.documentElement;
  const wall = [...document.querySelectorAll('.wp-img')].filter(el => el.style.opacity === '1');
  if (wall.length !== 1) throw Error('Expected one visible wallpaper');
  const raster = wall[0].querySelector('canvas:not([hidden])');
  const im = raster || new Image();
  if (!raster) {
    im.src = wall[0].style.backgroundImage.slice(5, -2);
    await im.decode();
  }
  const edge = one('#lg-scroll-edge'), top = edge.getBoundingClientRect().top;
  const cv = document.createElement('canvas');
  cv.width = edge.width; cv.height = edge.height;
  const ctx = cv.getContext('2d'), fit = Math.max(innerWidth/im.width, innerHeight/im.height);
  const x = (im.width - innerWidth/fit)/2, y = (im.height - innerHeight/fit)/2;
  ctx.drawImage(im, x, y + top/fit, innerWidth/fit, 19/fit, 0, 0, cv.width, cv.height);
  const shade = getComputedStyle(one('.wp-scrim')).backgroundColor;
  ctx.fillStyle = shade; ctx.fillRect(0, 0, cv.width, cv.height);
  const origin = ctx.getImageData(0, 0, cv.width, 1).data;
  const actual = edge.getContext('2d').getImageData(0, 0, cv.width, 1).data;
  const diff = actual.reduce((sum, v, i) => sum + Math.abs(v - origin[i]), 0)/actual.length;
  return {
    size:[innerWidth, innerHeight], blur:S.wpBlur, shade, head:root.dataset.lgHead,
    ink:getComputedStyle(one('.brand-title')).color,
    title:root.dataset.lgTitle, titleInk:getComputedStyle(one('.device-heading h2')).color,
    veil:getComputedStyle(one('.header')).getPropertyValue('--lg-header-veil'),
    texture:raster ? im.getContext('2d').getImageData(0,0,im.width,im.height).data
      .reduce((v,c)=>(v*31+c)>>>0,0) : Array.from(im.src).reduce((v,c)=>(v*31+c.charCodeAt(0))>>>0,0),
    edgeError:+diff.toFixed(2), edgeOffset:top - one('.page.on').getBoundingClientRect().top,
    layers:['#hnc-optics','#lg-scroll-edge:not([hidden])','.wp-img'].map(s => document.querySelectorAll(s).length)
  };
}"""


def check(browser, preview, out):
    out.mkdir(parents=True, exist_ok=True)
    page, errors = open_preview(browser, preview.read_text(encoding="utf-8"))
    measurements = {}

    def record(name):
        frames(page)
        result = measurements[name] = page.evaluate(MEASURE)
        page.screenshot(path=out / f"{name}.png")
        if result["edgeError"] > 2 or abs(result["edgeOffset"]) > 0.5 or result["layers"] != [1, 1, 2]:
            errors.append(f"{name}: misaligned or duplicated edge")
        return result

    def blur(amount, name):
        previous = page.evaluate("HNCOptics.info.uploads")
        page.evaluate("n => setWpBlur(n, true)", amount)
        wait(page, f"HNCOptics.info.uploads > {previous}")
        return record(name)

    def identical(first, second):
        for key in ("size", "blur", "shade", "texture", "head", "ink", "veil"):
            a, b = measurements[first][key], measurements[second][key]
            if a != b:
                errors.append(f"{first} vs {second}: {key} changed from {a} to {b}")

    try:
        page.evaluate("setStyle('liquid');setTheme('light');setWpBlur(0,true);setWpDim(15,true)")
        page.evaluate(IMPORT)
        wait(page, """S.wpId === 'custom' && [...document.querySelectorAll('.wp-img')].some(el =>
          el.style.opacity === '1' && el.style.backgroundImage.includes(S.wpCustom))""")
        wait(page, "HNCOptics.info.path === 'webgl'")
        record("source")
        sharp = blur(3, "first")
        soft = blur(23, "soft")
        blur(3, "cached")
        if sharp["head"] != "light" or soft["head"] != "dark" or sharp["ink"] == soft["ink"]:
            errors.append("brightness change did not switch the brand ink")
        identical("first", "cached")

        blur(22, "before-turn")
        for w, h in [(844, 390), (390, 844), (844, 390)]:
            page.set_viewport_size({"width": w, "height": h})
        page.wait_for_timeout(520)  # include the debounced recrop
        if record("landscape")["head"] != "light":
            errors.append("landscape crop kept the dark header band")
        page.set_viewport_size({"width": 390, "height": 844})
        page.wait_for_timeout(520)
        record("after-turn")
        identical("before-turn", "after-turn")

        # A manual selection must outlive an engine teardown and remount.
        page.evaluate("setStyle('alpha2')")
        wait(page, "!document.querySelector('#hnc-optics,#lg-scroll-edge')")
        page.evaluate("setStyle('liquid')")
        wait(page, "HNCOptics.info.path === 'webgl'")
        page.wait_for_timeout(460)
        record("restored")
        identical("before-turn", "restored")
        # Pan the unframed heading from the light stripe onto the dark field.
        # Only the title's sample should move. The fixed brand stays put.
        page.evaluate("setWpDim(0,true)")
        plain = blur(0, "plain")
        for route in ("apps", "devices"):
            page.tap("#tab-" + route)
            wait(page, f"S.page === '{route}' && !gliding.length")
        page.wait_for_timeout(160)
        returned = record("returned")
        if (returned["title"], returned["titleInk"]) != (plain["title"], plain["titleInk"]):
            errors.append("device title kept a sample from the moving page")
        page.evaluate("document.querySelector('.page.on').scrollTop=138")
        page.wait_for_timeout(530)
        pan = record("pan")
        if plain["title"] != "light" or pan["title"] != "dark" or plain["titleInk"] == pan["titleInk"]:
            errors.append("title ink failed to follow the settled scroll position")
        if plain["ink"] != pan["ink"]:
            errors.append("fixed brand ink changed during scroll")
        page.evaluate("setTheme('dark');setWpDim(55,true)")
        page.wait_for_timeout(650)
        record("night-scroll")

        page.evaluate(IMPORT, "remove")
        page.wait_for_timeout(650)
        page.screenshot(path=out / "removed.png")
        removed = measurements["removed"] = page.evaluate("""() => ({
          selected:S.wpId, saved:LS.get('hnc6.wp_id'), ready:document.documentElement.hasAttribute('data-wp-ready'),
          visible:[...document.querySelectorAll('.wp-img')].filter(el => el.style.opacity === '1').length
        })""")
        if removed != {"selected": "none", "saved": "none", "ready": False, "visible": 0}:
            errors.append(f"late file load overrode wallpaper removal: {removed}")

        page.evaluate(IMPORT, "replace")
        page.wait_for_timeout(650)
        replaced = measurements["replaced"] = page.evaluate("""async () => {
          const im = new Image();
          im.src = S.wpCustom;
          await im.decode();
          const visible = [...document.querySelectorAll('.wp-img')].filter(el => el.style.opacity === '1');
          return {selected:S.wpId, size:[im.width,im.height],
                  saved:LS.get('hnc6.wp_custom') === S.wpCustom && LS.get('hnc6.wp_id') === 'custom',
                  matches:visible.length === 1 && visible[0].style.backgroundImage.includes(S.wpCustom)};
        }""")
        page.screenshot(path=out / "replaced.png")
        if replaced != {"selected": "custom", "size": [128, 64], "saved": True, "matches": True}:
            errors.append(f"last of two uploaded wallpapers was not retained: {replaced}")

        for mode in ("denied", "quota", "partial", "retry"):
            state = measurements[mode] = page.evaluate(STORAGE, mode)
            if not state["displayed"] or state["size"] != (1280 if mode == "retry" else 1600):
                errors.append(f"{mode}: wrong session wallpaper: {state}")
            if mode == "retry":
                if not state["saved"] or state["encodes"] != [1600, 1280]:
                    errors.append(f"{mode}: reduced resolution wallpaper was not saved: {state}")
            elif not state["originalId"] or not state["originalImage"] or not state["reselectSafe"]:
                errors.append(f"{mode}: failed import changed persisted selection: {state}")
            if mode == "denied" and state["encodes"] != [1600]:
                errors.append(f"{mode}: redundant encoding for blocked storage: {state}")
            if mode == "quota" and len(state["encodes"]) < 2:
                errors.append(f"{mode}: did not retry after quota error: {state}")
    finally:
        page.context.close()
        data = {"measurements": measurements, "failures": errors}
        (out / "wallpaper.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    if errors:
        raise AssertionError("\n".join(errors))
    print("PASS blur cache, rotation, theme and page changes, scroll edge, interrupted import and storage fallback")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("preview", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    with sync_playwright() as engine:
        browser = launch(engine)
        check(browser, args.preview, args.output)
        browser.close()
