require "spec"
require "../src/zone_file_check"

HEAD = <<-ZONE
  $ORIGIN example.com.
  $TTL 3600
  @ IN SOA ns1.example.net. admin.example.com. 1 7200 3600 1209600 3600
  @ IN NS ns1.example.net.
  @ IN NS ns2.example.net.

  ZONE

def zone_file(name : String) : String
  File.read("#{__DIR__}/zones/#{name}")
end

def codes(found : Array(ZoneFileCheck::Finding))
  found.map { |finding| {finding.line, finding.code} }
end

# Checks the lines in an otherwise good zone.
def expect_clean(lines : String, file = __FILE__, line = __LINE__)
  ZoneFileCheck.check("#{HEAD}#{lines}\n").map(&.to_s).should(be_empty, file: file, line: line)
end

# Expects exactly one mistake, with these words in its sentence. Line 1 is the first of *lines*.
def expect_mistake(lines : String, number : Int32, code : String, words : String, file = __FILE__, line = __LINE__)
  found = ZoneFileCheck.check("#{HEAD}#{lines}\n")
  codes(found).should(eq([{number + 5, code}]), file: file, line: line)
  found.first.message.should(contain(words), file: file, line: line)
end

def includes(numbers : Range(Int32, Int32)) : String
  numbers.join(' ') { |number| "include:s#{number}.example.net" }
end
