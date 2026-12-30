# LineageOS for the Qin F21 Pro

Release-signed Android 17 builds for the 3/32 and 4/64 models. Vanilla and GApps have separate update feeds.

[Downloads](https://alltechdev.github.io/f21_lineage_builds/) · [Device tree](https://github.com/alltechdev/android_device_duoqin_f21pro) · [Kernel](https://github.com/alltechdev/android_kernel_duoqin_mt6761-ack)

## OTA feeds

Keep the full OTA first. Add a smaller incremental for each supported source build. Leave a channel empty (`[]`) until a signed update is verified on the phone.

- Before publishing, run `python3 -IB tools/check_ota.py`.
- After deployment, add `--live` to compare both feeds with GitHub Pages.
