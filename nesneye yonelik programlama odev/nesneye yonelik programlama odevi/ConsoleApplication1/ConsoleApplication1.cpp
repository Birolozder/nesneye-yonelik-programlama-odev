#include <iostream>
#include <string>
#include <vector>
#include <algorithm>
#include <memory>
#include <map>

using namespace std;

struct LogEntry {
    string timestamp;
    string sourceIp;
    string action;
    string user;
};

class DetectionRule {
public:
    virtual void analyze(const vector<LogEntry>& timeline) = 0;
    virtual ~DetectionRule() = default;
};

class BruteForceRule : public DetectionRule {
public:
    void analyze(const vector<LogEntry>& timeline) override {
        map<string, int> failedAttempts;

        for (const auto& log : timeline) {
            if (log.action == "Login_Failed") {
                failedAttempts[log.sourceIp]++;
            }
        }

        for (const auto& attempt : failedAttempts) {
            if (attempt.second >= 3) {
                cout << "[ALARM] Brute Force Tespiti! Kaynak IP: " << attempt.first
                    << " (" << attempt.second << " basarisiz deneme)\n";
            }
        }
    }
};

class PrivilegeEscalationRule : public DetectionRule {
public:
    void analyze(const vector<LogEntry>& timeline) override {
        for (const auto& log : timeline) {
            if (log.action == "SU_ROOT" && log.user != "admin") {
                cout << "[ALARM] Yetki Yukseltme Denemesi! Kullanici: "
                    << log.user << " | Zaman: " << log.timestamp << "\n";
            }
        }
    }
};

class TimelineAnalyzer {
private:
    vector<LogEntry> logs;
    vector<unique_ptr<DetectionRule>> rules;

public:
    void addLog(const string& time, const string& ip, const string& action, const string& user) {
        logs.push_back({ time, ip, action, user });
    }

    void addRule(unique_ptr<DetectionRule> rule) {
        rules.push_back(move(rule));
    }

    void sortLogs() {
        sort(logs.begin(), logs.end(), [](const LogEntry& a, const LogEntry& b) {
            return a.timestamp < b.timestamp;
            });
    }

    void executeAnalysis() {
        sortLogs();

        cout << "\n--- ZAMAN CIZELGESI ---\n";
        for (const auto& log : logs) {
            cout << log.timestamp << " | " << log.sourceIp << " | User: " << log.user << " | Islem: " << log.action << "\n";
        }

        cout << "\n--- GUVENLIK ANALIZI SONUCLARI ---\n";
        for (const auto& rule : rules) {
            rule->analyze(logs);
        }
    }
};

int main() {
    TimelineAnalyzer analyzer;

    analyzer.addRule(make_unique<BruteForceRule>());
    analyzer.addRule(make_unique<PrivilegeEscalationRule>());

    int secim = 0;

    while (secim != 2) {
        cout << "\n1- Yeni Log Ekle\n2- Analizi Calistir ve Cik\nSeciminiz: ";
        cin >> secim;

        if (secim == 1) {
            string time, ip, action, user;

            cout << "Zaman (Ornek 10:15) : ";
            cin >> time;
            cout << "IP Adresi           : ";
            cin >> ip;
            cout << "Islem               : ";
            cin >> action;
            cout << "Kullanici           : ";
            cin >> user;

            analyzer.addLog(time, ip, action, user);
            cout << "Log basariyla eklendi!\n";
        }
    }

    analyzer.executeAnalysis();

    return 0;
}