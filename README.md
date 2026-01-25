# XLogE - XLog 日志文件解码器

XLogE 是一个用 Rust 编写的工具，用于解析和解码 XLog 格式的日志文件。这些日志文件通常经过各种编码和压缩方式处理，XLogE 支持多种编码和压缩格式的解码。

## 功能特性

- **XLog 解码支持**：
  - XOR 编码
  - Raw Deflate 压缩
  - Zstd 压缩
  - 分块格式
- **日志合并功能**：
  - 按时间戳合并多个日志文件
  - 自动排序日志条目
- **智能过滤**：
  - 基于标签过滤日志条目
  - 支持多行日志条目过滤
  - 可同时过滤多个标签
- 自动检测日志条目结构
- 处理序列号间隔和数据损坏
- 批量处理整个目录中的 `.xlog` 文件
- 详细的日志输出和错误处理

## 支持的日志格式

XLogE 支持多种日志格式类型：

| 魔术字节 | 描述 |
|---------|------|
| 0x03 | XOR 编码 |
| 0x04 | XOR + Raw Deflate 压缩 |
| 0x05 | 分块 + XOR + Raw Deflate 压缩 |
| 0x06 | 无压缩 |
| 0x07 | ECDH/TEA + Raw Deflate 压缩 (部分支持) |
| 0x08 | 无压缩无加密 |
| 0x09 | 仅 Raw Deflate 压缩 |
| 0x0A | ECDH/TEA + Zstd 压缩 (部分支持) |
| 0x0B | 仅 Zstd 压缩 |
| 0x0C | ECDH/TEA + Zstd 压缩 (异步) (部分支持) |
| 0x0D | 仅 Zstd 压缩 (异步) |

## 安装

### 从源码编译

1. 确保已安装 Rust 和 Cargo（[rustup.rs](https://rustup.rs/)）
2. 克隆此仓库：
   ```
   git clone https://github.com/your-username/xloge.git
   cd xloge
   ```
3. 编译发布版本：
   ```
   cargo build --release
   ```
4. 可执行文件将位于 `target/release/xloge`

### 依赖项

XLogE 依赖以下 Rust crate：
- byteorder - 二进制数据读取
- clap - 命令行参数解析
- flate2 - Deflate 压缩支持
- glob - 文件匹配模式
- log - 日志框架
- env_logger - 日志实现
- thiserror - 错误类型定义
- zstd - Zstd 压缩支持
- regex - 日志过滤和时间戳解析
- chrono - 时间戳处理
- lazy_static - 静态正则表达式编译

## 使用方法

XLogE 提供了灵活的命令行接口，支持 XLog 解码、日志合并和过滤功能。

### 基本语法

```bash
xloge [选项] [输入文件/目录] [输出文件]
```

### 选项

- `-m, --merge` - 合并多个日志文件并按时间戳排序
- `-f, --filter-tags <标签>` - 过滤指定标签的日志条目（多个标签用逗号分隔）
- `-c, --clean` - 解码成功后删除原始 xlog 文件（节省磁盘空间）

### 使用示例

#### 1. XLog 解码（原始功能）

解码单个文件（自动生成输出文件名）：
```bash
xloge example.xlog
# 生成 example.log
```

解码单个文件并指定输出路径：
```bash
xloge example.xlog output.log
```

解码当前目录中的所有 .xlog 文件：
```bash
xloge
```

解码指定目录中的所有 .xlog 文件：
```bash
xloge /path/to/logs/
```

**解码并清理原始文件**（节省磁盘空间）：
```bash
# 解码单个文件并删除原始 xlog
xloge example.xlog --clean

# 解码目录中所有文件并删除原始 xlog
xloge /path/to/logs/ --clean

# 使用短选项
xloge -c
```

⚠️ **注意**：使用 `--clean` 选项会在解码成功后永久删除原始 .xlog 文件，请确保不再需要这些文件！

#### 2. 日志合并

合并当前目录中的所有 .log 文件：
```bash
xloge --merge
# 生成 merged.log
```

合并指定目录中的所有 .log 文件：
```bash
xloge --merge /path/to/logs/ output.log
```

#### 3. 日志过滤

过滤单个日志文件中的指定标签：
```bash
xloge input.log output.log --filter-tags OfflineDownload,TLPlayerCore
```

过滤单个文件（自动生成输出文件名）：
```bash
xloge input.log --filter-tags TLPlayerCore
# 生成 input_filtered.log
```

#### 4. 合并 + 过滤（组合使用）

合并多个日志文件并同时过滤指定标签：
```bash
xloge --merge --filter-tags OfflineDownload,TLPlayerCore . merged_clean.log
```

这会：
1. 读取目录中所有 .log 文件
2. 过滤掉包含 `[OfflineDownload]` 或 `[TLPlayerCore]` 标签的日志条目
3. 按时间戳排序所有剩余的日志条目
4. 输出到 merged_clean.log

### 完整工作流示例

**方案 1: 保留原始文件**
```bash
# 步骤 1: 解码所有 xlog 文件
xloge /path/to/xlog_files/

# 步骤 2: 合并并过滤日志
xloge --merge --filter-tags OfflineDownload,TLPlayerCore /path/to/xlog_files/ final_output.log
```

**方案 2: 节省空间（推荐）**
```bash
# 一步到位：解码并自动删除原始 xlog 文件
xloge /path/to/xlog_files/ --clean

# 然后合并并过滤
xloge --merge --filter-tags OfflineDownload,TLPlayerCore /path/to/xlog_files/ final_output.log
```

## 日志级别

可以通过设置 `RUST_LOG` 环境变量控制日志级别：

```
RUST_LOG=debug xloge example.xlog
```

可用的日志级别：error、warn、info、debug、trace

## 错误处理

XLogE 设计为即使在遇到损坏的数据时也能继续操作。当检测到错误时，程序会：
1. 记录错误到日志输出
2. 在输出文件中插入错误标记
3. 尝试找到下一个有效日志条目并继续处理

## 日志过滤说明

### 时间戳格式

XLogE 能够识别和解析以下格式的时间戳：
```
[2026-01-17 +8.0 22:43:08.591]
```

### 多行日志处理

过滤器会自动处理多行日志条目：
- 检测以时间戳开头的行作为新日志条目的开始
- 将后续没有时间戳的行视为当前日志条目的延续
- 如果日志条目的第一行包含要过滤的标签，整个条目（包括所有延续行）都会被过滤掉

### 示例

原始日志：
```
[I][2026-01-17 +8.0 22:43:08.015][0, 0*][TLPlayerCore][TVKAuthenticator.mm:264]...
bundleID=com.example.app
ver=2000
platform=4330403
```

使用 `--filter-tags TLPlayerCore` 后，上述整个多行条目都会被删除。

## 性能统计示例

合并 18 个日志文件的实际测试结果：

```
输入: 18 个 .log 文件 (约 108MB)
过滤标签: OfflineDownload, TLPlayerCore
结果:
  - 保留的日志条目: 58,279
  - 过滤掉的条目: 340,841 (85.4%)
  - 输出文件大小: 17MB
  - 处理时间: < 2秒
```

## 许可证

[待定] - 请添加合适的许可证信息
