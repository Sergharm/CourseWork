#pragma once
#include <QJsonObject>
#include <QString>
#include <QStringList>

struct ClamResult {
    QString status = "not_requested";
    QString message;
    QString signature;
    QString source = "system";

    QJsonObject json() const;
};

QStringList databaseFiles(const QString& directory);

// Исполняемый файл задаёт приложение, путь к образцу в аргументы не попадает.
ClamResult scanWithClamAv(const QByteArray& data,
                          const QString& scanner = "/usr/bin/clamscan",
                          int timeoutMs = 90000, const QString& directory = {});
