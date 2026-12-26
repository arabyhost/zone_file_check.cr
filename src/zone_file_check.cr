require "./zone_file_check/*"

# Reads a DNS zone file (RFC 1035, section 5) and says what is wrong with it.
#
# Nothing here asks the network: everything is found in the text alone.
#
# ```
# text = File.read("example.com.zone")
# ZoneFileCheck.check(text).each { |finding| puts finding }
# ZoneFileCheck.parse(text).records.select { |record| record.type == "MX" }.map(&.target)
# ```
module ZoneFileCheck
  VERSION = "1.0.0"

  # Finds the mistakes that break sites and mail, in the order of the lines. The list is empty when
  # nothing is wrong.
  #
  # *origin* is the zone's name, for a file that says it neither with `$ORIGIN` nor with an SOA
  # record of a full name.
  #
  # ```
  # ZoneFileCheck.check("www CNAME example.com", origin: "example.com").first.code # => "missing-dot"
  # ```
  def self.check(text : String, origin : String? = nil) : Array(Finding)
    Checker.new(parse(text, origin)).findings
  end

  # Reads the records without checking them. For *origin* see `.check`.
  #
  # ```
  # record = ZoneFileCheck.parse("www 1h IN CNAME @", origin: "example.com").records.first
  # record.name   # => "www.example.com"
  # record.ttl    # => 3600
  # record.target # => "example.com"
  # ```
  def self.parse(text : String, origin : String? = nil) : Zone
    Parser.new(text, origin).zone
  end
end
