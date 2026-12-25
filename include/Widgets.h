#pragma once
#include <QLabel>
#include <QPushButton>
#include <QVBoxLayout>

namespace Widgets {
QLabel* label(const QString& text, const char* style = "soft");
QPushButton* button(const QString& text, const char* style = "button");
QVBoxLayout* card(QVBoxLayout* page);
}
