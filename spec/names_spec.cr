require "./spec_helper"

NAMES = {
  "موقع.مصر"          => "xn--4gbrim.xn--wgbh1c",
  "السعودية"          => "xn--mgberp4a5d4ar",
  "امارات"            => "xn--mgbaam7a8h",
  "المغرب"            => "xn--mgbc0a9azcg",
  "bücher.example"    => "xn--bcher-kva.example",
  "例え.テスト"            => "xn--r8jz45g.xn--zckzah",
  "пример.испытание"  => "xn--e1afmkfd.xn--80akhbyknj4f",
  "παράδειγμα.δοκιμή" => "xn--hxajbheg2az3al.xn--jxalpdlp",
  "उदाहरण.परीक्षा"    => "xn--p1b6ci4b4b3a.xn--11b5bs3a9aj6g",
  "☃.example."        => "xn--n3h.example.",
  "www.example.com"   => "www.example.com",
  # Samples of RFC 3492, section 7.1
  "ليهمابتكلموشعربي؟"            => "xn--egbpdaj6bu4bxfgehfvwxn",
  "他们为什么不说中文"                    => "xn--ihqwcrb4cv8a8dqg056pqjye",
  "למההםפשוטלאמדבריםעברית"       => "xn--4dbcagdahymbxekheh6e0a7fei0b",
  "почемужеонинеговорятпорусски" => "xn--b1abfaaepdrnnbgefbadotcwatmq2g4l",
}

describe ZoneFileCheck do
  it "converts names there and back" do
    NAMES.each do |letters, ascii|
      ZoneFileCheck.to_ascii(letters).should eq ascii
      ZoneFileCheck.to_unicode(ascii).should eq letters
    end
  end

  it "makes letters small and puts them together" do
    ZoneFileCheck.to_ascii("BU\u0308CHER").should eq "xn--bcher-kva"
    # An alef and a madda on their own become one letter
    ZoneFileCheck.to_ascii("\u0627\u0653").should eq ZoneFileCheck.to_ascii("\u0622")
  end

  it "refuses what has no other form" do
    expect_raises(ArgumentError) { ZoneFileCheck.to_ascii("م" * 63) }
    {"xn--", "xn--a-", "xn--ü", "xn--99999999"}.each do |name|
      expect_raises(ArgumentError) { ZoneFileCheck.to_unicode(name) }
    end
  end
end
