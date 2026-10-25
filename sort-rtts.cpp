// sort-rtts.cpp —— 读取 rtts*.csv，按延迟升序输出到 rtts_sorted.csv
//
// 读写与排序逻辑在 rtts-sort.h（header-only），这里只负责命令行与汇总输出。
// 支持传入多个输入文件（便于把多个网段的结果合并排序）。

#include <iostream>
#include <string>
#include <vector>

#include "rtts-sort.h"

static void print_usage(const char *prog) {
    std::cout << "sort-rtts —— 读取 rtts*.csv，按延迟升序输出" << std::endl;
    std::cout << "用法: " << prog << " [选项] [输入CSV...]" << std::endl;
    std::cout << "  不传输入文件时默认读取 rtts.csv" << std::endl;
    std::cout << "  --output=<path>   输出 CSV 路径（默认 rtts_sorted.csv；先写临时文件再原子替换）" << std::endl;
    std::cout << "  -h, --help        显示本帮助并退出（返回码 0）" << std::endl;
}

int main(int argc, char *argv[]) {
    std::vector<std::string> inputs;
    std::string output = "rtts_sorted.csv";
    for (int i = 1; i < argc; ++i) {
        if (argv[i] == NULL || argv[i][0] == '\0') continue;
        std::string a(argv[i]);
        if (a == "-h" || a == "--help") {
            print_usage(argv[0] != NULL ? argv[0] : "sort-rtts");
            return 0;
        }
        if (a.compare(0, 9, "--output=") == 0) {
            output = a.substr(9);
            if (output.empty()) {
                std::cerr << "--output 需要非空路径" << std::endl;
                return 1;
            }
            continue;
        }
        if (a.size() > 1 && a[0] == '-') {
            std::cerr << "未知参数: " << a << std::endl;
            print_usage(argv[0] != NULL ? argv[0] : "sort-rtts");
            return 1;
        }
        inputs.push_back(a);
    }
    if (inputs.empty()) inputs.push_back("rtts.csv");

    std::vector<rtts::Row> rows;
    long skipped = 0;
    std::string header;
    bool header_seen = false;
    long files_ok = 0;

    for (size_t i = 0; i < inputs.size(); ++i) {
        std::string err;
        long n = rtts::load_csv(inputs[i], rows, skipped, header, header_seen, err);
        if (n < 0) {
            std::cerr << err << std::endl;
            continue;
        }
        ++files_ok;
    }

    if (files_ok == 0) {
        std::cerr << "没有成功读取任何输入文件" << std::endl;
        return 1;
    }

    rtts::sort_rows(rows);

    std::string err;
    if (!rtts::write_csv(output, rows, header, header_seen, err)) {
        std::cerr << err << std::endl;
        return 1;
    }

    std::cout << "已排序 " << rows.size() << " 行";
    if (skipped > 0) std::cout << "，跳过 " << skipped << " 行无法解析延迟的记录";
    std::cout << " -> " << output << std::endl;
    return 0;
}
