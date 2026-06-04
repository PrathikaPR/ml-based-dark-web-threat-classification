#include <ESP8266WiFi.h>
#include <ESP8266WebServer.h>
#include <Wire.h>
#include <LiquidCrystal_I2C.h>

#define GREEN D5
#define YELLOW D6
#define RED D7
#define BUZZER D8

const char* ssid = "PrathikaPR"; 
const char* password = "nopassword";

ESP8266WebServer server(80);
LiquidCrystal_I2C lcd(0x27, 16, 2);

void allOff() {
  digitalWrite(GREEN, LOW);
  digitalWrite(YELLOW, LOW);
  digitalWrite(RED, LOW);
  digitalWrite(BUZZER, LOW);
}

void showLCD(String msg) {
  lcd.clear();
  lcd.setCursor(0, 0);
  lcd.print("THREAT STATUS:");
  lcd.setCursor(0, 1);
  lcd.print(msg);
}

void handleSafe() {
  allOff();
  digitalWrite(GREEN, HIGH);
  showLCD("SAFE");
  server.send(200, "text/plain", "SAFE");
}

void handleWarning() {
  allOff();
  digitalWrite(YELLOW, HIGH);
  showLCD("WARNING");
  server.send(200, "text/plain", "WARNING");
}

void handleDanger() {
  allOff();
  digitalWrite(RED, HIGH);
  showLCD("DANGER");

  digitalWrite(BUZZER, HIGH);
  delay(500);
  digitalWrite(BUZZER, LOW);

  server.send(200, "text/plain", "DANGER");
}

void setup() {
  Serial.begin(115200);

  pinMode(GREEN, OUTPUT);
  pinMode(YELLOW, OUTPUT);
  pinMode(RED, OUTPUT);
  pinMode(BUZZER, OUTPUT);

  allOff();

  Wire.begin(D2, D1);
  lcd.init();
  lcd.backlight();
  showLCD("CONNECTING");

  WiFi.begin(ssid, password);

  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }

  Serial.println();
  Serial.println("WiFi connected");
  Serial.println(WiFi.localIP());

  showLCD("WIFI OK");

  server.on("/safe", handleSafe);
  server.on("/warning", handleWarning);
  server.on("/danger", handleDanger);

  server.begin();
  Serial.println("ESP SERVER STARTED");
}

void loop() {
  server.handleClient();
}