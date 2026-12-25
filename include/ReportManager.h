#pragma once

#include <filesystem>
#include <string>

enum class ReportFormat { Text, Json };

class ReportManager {
public:
    explicit ReportManager(const std::string& user);
    std::filesystem::path save(const std::string& text, ReportFormat format = ReportFormat::Text) const;
private:
    std::filesystem::path directory_;
};
