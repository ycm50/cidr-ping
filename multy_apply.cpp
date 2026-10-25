// multy_apply.cpp —— 从文件逐行读取 CIDR，逐个扫描，并把结果合并成一份表
//
// 改动要点：
//   * 不再每次调用都覆盖 rtts.csv：每次运行先把上一轮的文件规整掉，
//     再把每个网段的结果用同一张表头合并到一个文件，最后输出汇总；
//   * 逐行严格解析：跳过空行与以 '#' 开头的注释行；
//   * 传播错误：某一段失败只记录并继续，但全部失败时以非 0 退出；
//   * 固定以 TCP 模式调用核心（与旧行为一致），但允许通过环境变量覆盖参数已无必要。

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <vector>

#include "cidr-ping.h"
#include "text-util.h"

static void print_usage(const char *prog) {
    printf("multy_apply —— 从文件读取多个 CIDR 并逐个扫描，合并结果\n");
    printf("用法: %s <cidr文件> <端口> <CIDR数量> [--output=<path>]\n", prog);
    printf("  --output=<path>   合并结果 CSV 路径（默认 rtts_merged.csv；原子替换）\n");
    printf("  -h, --help        显示本帮助并退出（返回码 0）\n");
}

// 把 part 追加到 merged（不存在则创建并写入表头）
static bool append_without_header(const char *src, const char *dst) {
    FILE *in = fopen(src, "rb");
    if (in == NULL) return false;
    FILE *out = fopen(dst, "ab");
    if (out == NULL) { fclose(in); return false; }

    char line[8192];
    bool first = true;
    while (fgets(line, sizeof(line), in) != NULL) {
        if (first) {
            first = false;
            // 跳过 BOM
            char *p = line;
            if ((unsigned char)p[0] == 0xEF && (unsigned char)p[1] == 0xBB && (unsigned char)p[2] == 0xBF) {
                p += 3;
            }
            // 跳过表头行
            if (strncmp(p, "ip,ip_with_brackets", 19) == 0) continue;
            fputs(p, out);
            continue;
        }
        fputs(line, out);
    }

    fclose(in);
    fclose(out);
    return true;
}

int main(int argc, char *argv[]) {
    /* cidrfile port num_of_cidr [--output=<path>] */

    std::vector<std::string> positional;
    std::string merged = "rtts_merged.csv";
    for (int i = 1; i < argc; ++i) {
        if (argv[i] == NULL) continue;
        std::string a(argv[i]);
        if (a == "-h" || a == "--help") {
            print_usage(argv[0] != NULL ? argv[0] : "multy_apply");
            return 0;
        }
        if (a.compare(0, 9, "--output=") == 0) {
            merged = a.substr(9);
            if (merged.empty()) {
                printf("--output 需要非空路径\n");
                return 1;
            }
            continue;
        }
        positional.push_back(a);
    }

    if (positional.size() < 3) {
        print_usage(argv[0] != NULL ? argv[0] : "multy_apply");
        return 1;
    }

    FILE *file = fopen(positional[0].c_str(), "r");
    if (file == NULL) {
        printf("无法打开文件: %s\n", positional[0].c_str());
        return 1;
    }

    // 汇总文件：先写临时文件，全部完成后原子替换目标
    const std::string merged_tmp = atomic_temp_path(merged);
    {
        FILE *m = fopen(merged_tmp.c_str(), "wb");
        if (m == NULL) {
            printf("无法创建 %s\n", merged_tmp.c_str());
            fclose(file);
            return 1;
        }
        fprintf(m, "\xEF\xBB\xBF");
        fprintf(m, "ip,ip_with_brackets,ip_port_with_brackets,延迟,detail\n");
        fclose(m);
    }

    char line[512];
    int segments = 0;
    int failed = 0;
    bool have_last = false;
    // 每个网段单独跑一次核心；中间结果使用带 pid 的唯一路径，避免与其它实例
    // 的 rtts.csv 互相覆盖。结束时把最后一次成功结果替换到 rtts.csv（保持旧行为）。
    const std::string partial = atomic_temp_path("rtts_part.csv");

    while (fgets(line, sizeof(line), file) != NULL) {
        line[strcspn(line, "\r\n")] = 0;

        // 去空白
        std::string cidr(line);
        size_t b = 0;
        while (b < cidr.size() && (cidr[b] == ' ' || cidr[b] == '\t')) ++b;
        size_t e = cidr.size();
        while (e > b && (cidr[e - 1] == ' ' || cidr[e - 1] == '\t')) --e;
        cidr = cidr.substr(b, e - b);

        if (cidr.empty() || cidr[0] == '#') continue; // 空行 / 注释

        ++segments;

        const std::string out_arg = "--output=" + partial;
        char prog[] = "cidr-ping";
        char *args[] = {
            prog,
            const_cast<char *>(cidr.c_str()),
            const_cast<char *>(positional[1].c_str()),
            const_cast<char *>(positional[2].c_str()),
            const_cast<char *>(out_arg.c_str()),
            NULL
        };

        int rc = cidr_ping_main(5, args);
        if (rc != 0) {
            printf("网段 %s 测试失败（返回码 %d），继续下一个\n", cidr.c_str(), rc);
            ++failed;
            continue;
        }

        have_last = true;
        if (!append_without_header(partial.c_str(), merged_tmp.c_str())) {
            printf("合并 %s 的结果失败\n", cidr.c_str());
            ++failed;
        }
    }

    fclose(file);

    if (have_last) {
        FILE *p = fopen(partial.c_str(), "rb");
        if (p != NULL) {
            fclose(p);
            if (!atomic_replace_file(partial, "rtts.csv")) {
                printf("警告: 无法更新 rtts.csv（%s 保留）\n", partial.c_str());
            }
        }
    }
    remove_file_quiet(partial);

    if (!atomic_replace_file(merged_tmp, merged)) {
        printf("无法替换合并结果: %s\n", merged.c_str());
        remove_file_quiet(merged_tmp);
        return 1;
    }

    printf("共处理 %d 个网段，失败 %d 个；合并结果: %s\n", segments, failed, merged.c_str());
    return (segments > 0 && failed == segments) ? 1 : 0;
}
