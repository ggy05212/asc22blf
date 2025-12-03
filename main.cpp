#include <cstdint>
#include <fstream>
#include <vector>
#include <string>
#include <sstream>
#include <iostream>
#include <cstring>
#include <clocale>
#include <cstdio>
#include <fcntl.h>
#include <algorithm>
#include <io.h>
#ifdef _WIN32
#include <windows.h>
#endif

// BLF结构体定义（小端序）
#pragma pack(push, 1)
struct BLF_FileHeader {
    uint32_t signature;       // 固定为0x424C4630 ("BLF0")
    uint32_t headerSize;      // 头大小（64）
    uint32_t headerVersion;   // 版本（1）
    uint32_t fileSize;        // 文件总大小
    uint64_t startTime;       // 起始时间戳（微秒）
    uint64_t stopTime;        // 结束时间戳（微秒）
    uint32_t objectCount;     // 对象数量
    uint32_t uncompressedSize;// 未压缩大小（等于fileSize）
    uint8_t  comment[32];     // 注释
};

struct BLF_ObjectHeader {
    uint32_t objectType;      // 对象类型（CAN_FRAME=0x1）
    uint32_t objectSize;      // 对象总大小（CAN帧为48）
    uint64_t timestamp;       // 时间戳（微秒）
    uint32_t flags;           // 标志位
    uint32_t clientIndex;     // 客户端索引（0）
};

struct BLF_CANFrame {
    uint32_t channel;         // 通道号（1）
    uint32_t flags;           // 帧标志（0=标准帧，1=扩展帧）
    uint32_t canId;           // CAN ID（扩展帧需左移1位）
    uint8_t  dlc;             // 数据长度
    uint8_t  data[8];         // 数据字节
    uint16_t reserved;        // 保留（0）
};
#pragma pack(pop)

// CAN帧结构体（解析ASC用）
struct CANFrame {
    double timestamp;         // 时间戳（秒）
    uint32_t id;              // CAN ID
    bool isExtended;          // 是否扩展帧
    uint8_t dlc;              // 数据长度
    uint8_t data[8] = {0};    // 数据字节
};

// 小端序写入函数（适配FILE*）
template <typename T>
void writeLittleEndian(FILE* file, const T& value) {
    uint8_t buffer[sizeof(T)];
    memcpy(buffer, &value, sizeof(T));
    for (size_t i = 0; i < sizeof(T); ++i) {
        fputc(buffer[i], file);
    }
}

std::vector<CANFrame> parseASC(const std::wstring& ascPath) {
    std::vector<CANFrame> frames;

    // 调试：打印路径
    std::wcerr << L"尝试打开路径：" << ascPath << std::endl;

    // MinGW下使用标准模式，去掉ccs=UTF-8
    FILE* ascFile = _wfopen(ascPath.c_str(), L"r");
    if (!ascFile) {
        std::cerr << "无法打开ASC文件！错误码：" << GetLastError() << std::endl;
        return frames;
    }

    char line[1024];
    size_t lineNum = 0;
    while (fgets(line, sizeof(line), ascFile)) {
        lineNum++;
        std::string lineStr(line);

        // 跳过注释、日期行和格式行
        if (lineStr.empty() || lineStr.find("date") != std::string::npos ||
            lineStr.find("base") != std::string::npos ||
            lineStr.find(":") != std::string::npos) {
            continue;
        }

        std::istringstream iss(lineStr);
        std::vector<std::string> parts;
        std::string token;

        // 替换原parts分割逻辑：
        while (iss >> token) {
            if (!token.empty()) { // 过滤空字符串
                parts.push_back(token);
            }
        }

        // 有效数据行格式：时间戳 通道 CANID Rx d DLC 数据...
        if (parts.size() < 8 || parts[4] != "d") {
            continue;
        }

        CANFrame frame;
        try {
            // 解析时间戳（秒）
            frame.timestamp = std::stod(parts[0]);

            // 解析CAN ID（十六进制）
            frame.id = static_cast<uint32_t>(std::stoul(parts[2], nullptr, 16));
            frame.isExtended = (frame.id > 0x7FF); // 扩展帧判断

            // 解析DLC
            frame.dlc = static_cast<uint8_t>(std::stoi(parts[5]));

            // 解析数据字节（从第6个字段开始）
            const size_t dataStart = 6;
            const size_t maxDataBytes = static_cast<size_t>(frame.dlc);
            for (size_t i = 0; i < maxDataBytes && (dataStart + i) < parts.size(); ++i) {
                frame.data[i] = static_cast<uint8_t>(std::stoul(parts[dataStart + i], nullptr, 16));
            }

            frames.push_back(frame);
        } catch (...) {
            std::cerr << "解析行 " << lineNum << " 失败: " << lineStr << std::endl;
            continue;
        }
    }

    fclose(ascFile);
    return frames;
}

// 将CAN帧写入BLF文件（宽字符路径支持）
bool writeBLF(const std::wstring& blfPath, const std::vector<CANFrame>& frames) {
    if (frames.empty()) {
        std::cerr << "没有可转换的CAN帧" << std::endl;
        return false;
    }

    // 将原writeBLF函数中的：
    FILE* blfFile = _wfopen(blfPath.c_str(), L"wb"); // 保持wb（二进制写入）即可，无需修改
    if (!blfFile) {
        std::cerr << "无法创建BLF文件" << std::endl;
        return false;
    }

    // 初始化BLF文件头
    BLF_FileHeader fileHeader;
    memset(&fileHeader, 0, sizeof(BLF_FileHeader));
    fileHeader.signature = 0x30464C42;  // "BLF0"小端序
    fileHeader.headerSize = 64;
    fileHeader.headerVersion = 1;
    fileHeader.objectCount = static_cast<uint32_t>(frames.size());
    fileHeader.startTime = static_cast<uint64_t>(frames[0].timestamp * 1e6);
    fileHeader.stopTime = static_cast<uint64_t>(frames.back().timestamp * 1e6);

    // 设置中文注释
    std::string comment = "ASC转BLF工具（中文注释）";
memcpy(fileHeader.comment, comment.c_str(), std::min<size_t>(comment.size(), 32ul));    // 先写入文件头占位
    fwrite(&fileHeader, sizeof(BLF_FileHeader), 1, blfFile);

    // 写入所有CAN帧
    for (const auto& frame : frames) {
        // 构造对象头
        BLF_ObjectHeader objHeader;
        memset(&objHeader, 0, sizeof(BLF_ObjectHeader));
        objHeader.objectType = 0x1;  // CAN_FRAME类型
        objHeader.objectSize = 48;   // 对象头(24) + CAN帧(24)
        objHeader.timestamp = static_cast<uint64_t>(frame.timestamp * 1e6);
        objHeader.flags = 0;
        objHeader.clientIndex = 0;

        // 构造CAN帧数据
        BLF_CANFrame canFrame;
        memset(&canFrame, 0, sizeof(BLF_CANFrame));
        canFrame.channel = 1; // 固定通道1
        canFrame.flags = frame.isExtended ? 1 : 0;
        canFrame.canId = frame.isExtended ? (frame.id << 1) : frame.id;
        canFrame.dlc = frame.dlc;
        memcpy(canFrame.data, frame.data, sizeof(canFrame.data));
        canFrame.reserved = 0;

        // 写入对象头（小端序）
        writeLittleEndian(blfFile, objHeader.objectType);
        writeLittleEndian(blfFile, objHeader.objectSize);
        writeLittleEndian(blfFile, objHeader.timestamp);
        writeLittleEndian(blfFile, objHeader.flags);
        writeLittleEndian(blfFile, objHeader.clientIndex);

        // 写入CAN帧数据（小端序）
        writeLittleEndian(blfFile, canFrame.channel);
        writeLittleEndian(blfFile, canFrame.flags);
        writeLittleEndian(blfFile, canFrame.canId);
        fputc(canFrame.dlc, blfFile);
        fwrite(canFrame.data, 1, 8, blfFile);
        writeLittleEndian(blfFile, canFrame.reserved);
    }

    // 更新文件头的文件大小和未压缩大小
    fseek(blfFile, 0, SEEK_END);
    uint32_t fileSize = static_cast<uint32_t>(ftell(blfFile));
    fseek(blfFile, offsetof(BLF_FileHeader, fileSize), SEEK_SET);
    writeLittleEndian(blfFile, fileSize);
    fseek(blfFile, offsetof(BLF_FileHeader, uncompressedSize), SEEK_SET);
    writeLittleEndian(blfFile, fileSize);

    fclose(blfFile);
    return true;
}

// 主转换函数
bool convertAscToBlf(const std::wstring& ascPath, const std::wstring& blfPath) {
    std::cout << "正在解析ASC文件..." << std::endl;
    std::vector<CANFrame> frames = parseASC(ascPath);

    if (frames.empty()) {
        std::cerr << "ASC文件解析失败或无有效数据" << std::endl;
        return false;
    }

    std::cout << "解析到 " << frames.size() << " 个CAN帧" << std::endl;
    std::cout << "正在生成BLF文件..." << std::endl;

    if (writeBLF(blfPath, frames)) {
        std::cout << "转换成功！" << std::endl;
        return true;
    } else {
        std::cerr << "BLF文件生成失败" << std::endl;
        return false;
    }
}

// 程序入口
int main() {
#ifdef _WIN32
    // 设置控制台编码为UTF-8
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    setlocale(LC_ALL, "zh_CN.UTF-8");
#endif

    // 支持中文路径（示例路径，请根据实际修改）
//    std::wstring ascPath = L"D:\\测试文件夹\\input.asc";
//    std::wstring blfPath = L"D:\\测试文件夹\\output.blf";

    // 测试用：如果不需要中文路径，可使用以下路径
     std::wstring ascPath = L"D:\\qt5project\\build-asc2blf-Desktop_Qt_5_12_2_MinGW_64_bit-Debug\\debug\\input.asc";
     std::wstring blfPath = L"D:\\qt5project\\build-asc2blf-Desktop_Qt_5_12_2_MinGW_64_bit-Debug\\debug\\output.blf";

    std::cout << "开始转换：" << std::endl;
    // 替换原输出路径的代码
    std::wcout << L"输入文件：" << ascPath << std::endl;
    std::wcout << L"输出文件：" << blfPath << std::endl;

    return convertAscToBlf(ascPath, blfPath) ? 0 : 1;
}
