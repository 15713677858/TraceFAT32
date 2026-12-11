# TraceFAT32

教学用途的 FAT32 卷镜像分析工具，使用 Python 3.9 或更新版本的标准库。只读取输入镜像，对 FAT32 根目录短文件名进行枚举，尝试从连续空闲簇提取已删除文件候选，并在连续空闲簇中雕刻 JPEG 结构候选。结果和 SHA-256 保存在新建目录。

## Windows PowerShell 复现

在本目录执行：

```powershell
python -m unittest -v test_tracefat32
python make_demo.py demo.img
python tracefat32.py demo.img result
Get-Content result\report.json
```

`demo.img` 和 `result` 不能事先存在；重复运行请更换名称或自行删除上次生成的文件。测试镜像约 33 MB，不含真实用户数据。sample.jpg 是 16×16 像素的可解码 JPEG，制作时已用 Pillow 检查。测试比较雕刻结果与该文件的完整字节内容。运行工具与测试均无需安装 Pillow。

分析自己的镜像时：`python tracefat32.py path\volume.img new_result`。输入必须是从 FAT32 卷引导扇区开始、长度与 BPB 一致的原始卷镜像，不能直接使用包含分区表的整盘镜像。程序一次读入整个镜像，运行内存需大于镜像大小。

## 解释与限制

- 目录分析仅支持根目录和 8.3 短文件名，不支持长文件名、子目录、文件系统修复或分区解析。镜像 FAT 表不一致时拒绝分析。
- 已删除目录项首字符已丢失，以 `?` 表示。恢复假设文件占用连续空闲簇，无法证明原始文件未被覆盖或曾连续存储。占用或越界簇会被拒绝。
- JPEG 雕刻仅扫描连续空闲簇，依据 SOI、EOI 及部分标记结构筛选；不解码验证，不保证文件完整，也可能误报或漏报，不支持碎片重组。
- `report.json` 记录镜像哈希、偏移和候选哈希。应另行保护原始证据并验证工作流程；演示结果不等于司法鉴定结论。
