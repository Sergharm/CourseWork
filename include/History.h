#pragma once
#include <QJsonArray>
#include <QJsonObject>

// В историю попадают только готовые отчёты, без копий образцов и журнала сеанса.
struct History {
    bool enabled = true;
    QJsonArray records;

};

class HistoryStore {
public:
    explicit HistoryStore(const QString& directory) : directory_(directory) {}
    History load() const;
    void append(const QJsonObject& report) const;
    void setEnabled(bool enabled) const;
    void clear() const;
private:
    QString directory_;
};
