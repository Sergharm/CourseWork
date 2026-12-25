#include "Gui.h"
#include <QApplication>
#include <QLabel>
#include <QLineEdit>
#include <QPainter>
#include <QProxyStyle>
#include <QStyleOption>
#include <QPushButton>
#include <QVBoxLayout>

namespace {
class SandboxStyle final : public QProxyStyle {
public:
    SandboxStyle() : QProxyStyle("Fusion") {}

    void drawPrimitive(PrimitiveElement element, const QStyleOption* option, QPainter* painter,
                       const QWidget* widget = nullptr) const override {
        if (element != PE_IndicatorCheckBox) {
            QProxyStyle::drawPrimitive(element, option, painter, widget);
            return;
        }
        const bool checked = option->state.testFlag(State_On);
        const bool enabled = option->state.testFlag(State_Enabled);
        const bool active = option->state & (State_MouseOver | State_HasFocus);
        const QColor edge = !enabled ? "#899bad" : checked ? "#00786f" : active ? "#00786f" : "#597084";
        painter->save();
        painter->setRenderHint(QPainter::Antialiasing);
        painter->translate(option->rect.topLeft());
        painter->scale(option->rect.width() / 20.0, option->rect.height() / 20.0);
        painter->setBrush(checked ? edge : QColor("#ffffff"));
        painter->setPen(QPen(edge, active ? 2 : 1.5));
        painter->drawRoundedRect(QRectF(1,1,18,18), 4, 4);
        if (checked) {
            painter->setPen(QPen(Qt::white, 2.4, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
            painter->drawPolyline(QPolygonF{{5,10}, {8.5,13.5}, {15,6.5}});
        }
        painter->restore();
    }
};
}

void setupStyle() {
    qApp->setStyle(new SandboxStyle);
    // В тёмной теме рабочего стола выпадающие окна получают свою системную палитру.
    // Устанавливаем цвета фона и текста вместе, включая неактивные окна.
    auto palette = qApp->style()->standardPalette();
    palette.setColor(QPalette::Window, QColor("#f4f7fa"));
    palette.setColor(QPalette::Base, Qt::white);
    palette.setColor(QPalette::Button, Qt::white);
    palette.setColor(QPalette::AlternateBase, QColor("#f5f9fb"));
    for (auto role : {QPalette::Text, QPalette::WindowText, QPalette::ButtonText}) {
        palette.setColor(role, QColor("#182f44"));
        palette.setColor(QPalette::Disabled, role, QColor("#607487"));
    }
    palette.setColor(QPalette::PlaceholderText, QColor("#586f82"));
    palette.setColor(QPalette::Highlight, QColor("#00786f"));
    palette.setColor(QPalette::HighlightedText, Qt::white);
    qApp->setPalette(palette);
    qApp->setStyleSheet(R"(
        QWidget { font: 14px "DejaVu Sans"; color:#182f44; }
        QDialog { background:#f4f7fa; }
        QLabel { background:transparent; }
        #brand { color:white; font-size:19px; font-weight:bold; }
        #heading { font-size:24px; font-weight:bold; }
        #subhead { font-size:16px; font-weight:bold; }
        #soft { color:#51677a; }
        #error { color:#ad3626; }
        #side { background:#12283c; }
        #sideNote { color:#bfd1e0; font-size:13px; }
        #card, QPlainTextEdit, QTableWidget { background:white; border:1px solid #d9e3eb; border-radius:12px; }
        QLineEdit, QComboBox { background:white; border:1px solid #cbd6df; border-radius:7px; padding:9px; }
        QLineEdit:focus, QComboBox:focus { border:1px solid #00857d; }
        QComboBox { padding-right:32px; }
        QComboBox::drop-down { width:30px; border:none; background:transparent; }
        QComboBox::down-arrow { image:none; width:0px; height:0px; }
        QComboBox QAbstractItemView {
            background-color:white; color:#182f44; border:1px solid #9db2c4; outline:none;
            selection-background-color:#00786f; selection-color:white;
        }
        QComboBox QAbstractItemView::item { min-height:32px; padding:2px 9px; color:#182f44; background:white; }
        QComboBox QAbstractItemView::item:selected, QComboBox QAbstractItemView::item:hover {
            color:white; background:#00786f;
        }
        QPushButton { background:white; border:1px solid #c6d4df; padding:10px 15px; border-radius:7px; font-weight:bold; }
        QPushButton:hover { background:#e8f4f5; border-color:#19877f; }
        QPushButton:focus { border:2px solid #24a89c; padding:9px 14px; }
        QPushButton#main { background:#00786f; color:white; border-color:#00786f; }
        QPushButton#main:hover { background:#00675e; }
        QPushButton:disabled, QPushButton#main:disabled { background:#edf1f5; color:#708598; border-color:#dae3ea; }
        QPushButton#nav { background:transparent; color:#c8d7e3; border-color:transparent; text-align:left; padding:9px 8px; }
        QPushButton#nav:hover { background:#1b394f; }
        QPushButton#nav:checked { color:#a0f4dc; background:#1c4653; }
        QTableWidget::item { padding:0px 6px; }
        QHeaderView::section { background:#e7eef4; padding:10px 6px; border:none; font-weight:bold; }
        QTableWidget { alternate-background-color:#f5f9fb; selection-background-color:#d0f0eb; selection-color:#123; }
        QPlainTextEdit { padding:12px; font:14px "DejaVu Sans Mono"; }
        QScrollArea, QScrollArea > QWidget > QWidget { background:#f4f7fa; }
        #section { color:#8db1c4; font-weight:bold; font-size:12px; }
        #value { font-size:25px; font-weight:bold; color:#00665f; }
        #caption { font-size:13px; color:#405b72; }
        #value:disabled, #caption:disabled { color:#718494; }
        #insight { background:#e2f2ef; border-radius:8px; padding:11px 15px; color:#155f59; }
        QPushButton#metric { background:white; border:1px solid #c8dce2; border-radius:11px; color:#006c64; padding:3px; }
        QPushButton#metric:hover { background:#def6f0; border-color:#19877f; }
        QPushButton#metric:disabled { background:#edf2f5; color:#667b8b; }
        QTreeWidget { background:white; border:1px solid #d9e3eb; border-radius:10px;
            alternate-background-color:#f5f9fb; selection-background-color:#d0f0eb; selection-color:#123; }
        QTreeWidget::item { padding:9px 5px; }
        QTableWidget#files::item { padding:9px 6px; }
        QCheckBox { spacing:9px; padding:6px; }
        QCheckBox::indicator { width:20px; height:20px; }
        QScrollBar:vertical { width:10px; background:#edf2f7; }
        QScrollBar::handle:vertical { background:#afc3cf; border-radius:4px; min-height:22px; }
        QToolTip { color:white; background:#12283c; }
    )");
}

QLabel* brand() {
    auto* label = new QLabel;
    QPixmap icon(44, 44);
    icon.fill(Qt::transparent);
    QPainter p(&icon);
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(QPen(QColor("#5ce1c3"), 3, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    p.drawPolygon(QPolygon{{3,13},{22,3},{41,13},{22,23}});
    for (int y : {21, 29}) p.drawPolyline(QPolygon{{3,y},{22,y+10},{41,y}});
    p.end();
    label->setPixmap(icon);
    return label;
}

Login::Login(const Account& account) {
    const bool existing = account.hasProfiles();
    create_ = !existing;
    setWindowTitle("LinuxSandbox · Вход");
    setFixedWidth(480);
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(0,0,0,0);
    root->setSpacing(0);
    auto* header = new QFrame;
    header->setObjectName("side");
    auto* top = new QHBoxLayout(header);
    top->setContentsMargins(34,20,34,20);
    top->addWidget(brand());
    auto* logo = new QLabel("LinuxSandbox");
    logo->setObjectName("brand");
    top->addWidget(logo, 1);
    root->addWidget(header);
    auto* form = new QVBoxLayout;
    root->addLayout(form);
    form->setContentsMargins(34,22,34,24);
    form->setSpacing(8);
    auto* title = new QLabel;
    title->setObjectName("heading");
    form->addWidget(title);
    auto* hint = new QLabel;
    hint->setObjectName("soft");
    hint->setWordWrap(true);
    form->addWidget(hint);
    auto field = [&](const char* key, bool hide) {
        auto* input = new QLineEdit;
        input->setObjectName(key);
        if (hide) input->setEchoMode(QLineEdit::Password);
        form->addWidget(input);
        return input;
    };
    form->addWidget(new QLabel("Имя пользователя"));
    auto* name = field("name", false);
    form->addWidget(new QLabel("Пароль"));
    auto* pass = field("password", true);
    auto* confirmation = new QLabel("Подтвердите пароль");
    form->addWidget(confirmation);
    auto* repeat = field("repeat", true);
    auto* error = new QLabel;
    error->setWordWrap(true);
    error->setMinimumHeight(20);
    error->setObjectName("error");
    form->addWidget(error);
    auto* submit = new QPushButton;
    submit->setObjectName("main");
    submit->setDefault(true);
    form->addWidget(submit);
    auto* toggle = new QPushButton;
    toggle->setObjectName("switchMode");
    toggle->setAutoDefault(false);
    form->addWidget(toggle);

    auto refreshForm = [=] {
        setWindowTitle(create_ ? "LinuxSandbox · Регистрация" : "LinuxSandbox · Вход");
        title->setText(create_ ? "Создание профиля" : "Вход в программу");
        hint->setText(create_ ? "Выберите имя и пароль. У каждого профиля своя история проверок."
                              : "Введите имя и пароль своего профиля.");
        name->clear();
        pass->clear();
        repeat->clear();
        error->clear();
        confirmation->setVisible(create_);
        repeat->setVisible(create_);
        name->setPlaceholderText(create_ ? "От 3 до 32 символов" : "");
        pass->setPlaceholderText(create_ ? "От 12 до 128 символов" : "");
        submit->setText(create_ ? "Создать профиль и войти" : "Войти");
        toggle->setText(create_ ? "Вернуться ко входу" : "Создать профиль");
        toggle->setVisible(!create_ || existing);
        name->setFocus();
        adjustSize();
    };
    refreshForm();
    connect(toggle, &QPushButton::clicked, this, [=] {
        create_ = !create_;
        refreshForm();
    });
    connect(submit, &QPushButton::clicked, this, [=, &account] {
        try {
            error->setText(account.authenticate(profile_, name->text().trimmed(), pass->text(),
                                                create_, repeat->text()));
        } catch (const std::exception& e) { error->setText(QString::fromUtf8(e.what())); }
        pass->clear();
        repeat->clear();
        if (error->text().isEmpty()) accept();
        else {
            pass->setFocus();
            adjustSize();
        }
    });
}
