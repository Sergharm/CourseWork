#pragma once
#include <QDialog>
#include <QJsonArray>
class QTreeWidget;
class QCheckBox;
#include <future>
#include "Account.h"
#include "Sandbox.h"

class QVBoxLayout;
class QLineEdit;
class QStackedWidget;
class QTableWidget;
class QPlainTextEdit;
class QComboBox;
class QLabel;
class QPushButton;
class QTimer;

QLabel* brand();
void setupStyle();

class Login : public QDialog {
public:
    explicit Login(const Account& account);
    const Profile& profile() const { return profile_; }
private:
    Profile profile_;
    bool create_ = false;
};

class Window : public QDialog {
public:
    explicit Window(const Profile& user);
protected:
    void dragEnterEvent(QDragEnterEvent* event) override;
    void dropEvent(QDropEvent* event) override;
private:
    enum Page { Input, Network, Log, Static, Overview, Processes, Files, Archive, Settings, PageCount };
    void overviewPage(QVBoxLayout* page);
    void processPage(QVBoxLayout* page);
    void filePage(QVBoxLayout* page);
    void archivePage(QVBoxLayout* page);
    void settingsPage(QVBoxLayout* page);
    void refreshActivity();
    void refreshHistory();
    void filterHistory();
    void selectRecord();
    QJsonObject archived() const;
    QLabel *title_, *subtitle_, *insight_, *fileCount_, *processCount_, *archiveCount_;
    QPushButton* metrics_[4];
    QLabel* values_[4];
    QPlainTextEdit *preview_, *summaryText_;
    QTableWidget *files_, *records_;
    QTreeWidget* processes_;
    QLineEdit *historySearch_, *fileSearch_;
    QCheckBox* historyEnabled_;
    QString databaseDir_;
    QJsonArray history_;
    void analysisPage(QVBoxLayout* page);
    void eventsPage(QVBoxLayout* page);
    void selectFile(const QString& path);
    enum class Task { StaticCheck, Antivirus, Run, Trace };
    void start(Task action);
    void inspectionPage(QVBoxLayout* page);
    void showInspection();
    void updateExport();
    void refresh();
    void filter();
    void save(ReportFormat format);
    void showPage(int index);

    Sandbox sandbox_;
    std::future<void> task_;
    QTimer* timer_;
    QStackedWidget* pages_;
    QPushButton* nav_[PageCount];
    bool inspectOnly_ = false;
    QPushButton *inspect_, *antivirus_, *trace_, *copy_;
    QLineEdit* reference_;
    QLabel *sample_, *digest_, *elfSummary_, *matches_, *clam_;
    QPlainTextEdit* dependencies_;
    QTableWidget* rules_;
    QPushButton *run_, *txt_, *json_, *details_;
    QLabel *file_, *info_, *status_, *count_, *notice_;
    QLabel *inspectionHint_, *traceHint_, *formatHeading_;
    QString launchHint_;
    QTableWidget* table_;
    QLineEdit* search_;
    QComboBox *outcome_, *examples_;
    QPlainTextEdit* journal_;
};
