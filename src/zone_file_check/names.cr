require "uri/punycode"

module ZoneFileCheck
  # Turns an Arabic or other international name into the form that DNS holds. The name is
  # normalised (NFKC) and written in small letters first. Whether a registry accepts the name is
  # not checked.
  #
  # Raises `ArgumentError` when a part of the name is longer than 63 characters.
  #
  # ```
  # ZoneFileCheck.to_ascii("موقع.مصر") # => "xn--4gbrim.xn--wgbh1c"
  # ```
  def self.to_ascii(name : String) : String
    ascii = URI::Punycode.to_ascii(name.unicode_normalize(:nfkc).downcase)
    if long = ascii.split('.').find { |label| label.size > 63 }
      raise ArgumentError.new("longer than 63 characters: #{long}")
    end
    ascii
  end

  # Turns the `xn--` parts of a name back into letters.
  #
  # Raises `ArgumentError` when a part begins with `xn--` and is not Punycode.
  #
  # ```
  # ZoneFileCheck.to_unicode("xn--4gbrim.xn--wgbh1c") # => "موقع.مصر"
  # ```
  def self.to_unicode(name : String) : String
    name.split('.').join('.') do |label|
      next label unless label.downcase.starts_with?("xn--")

      code = label[4..]
      raise ArgumentError.new("not Punycode: #{label}") unless code.matches?(/\A[a-z0-9-]*[a-z0-9]\z/i)

      URI::Punycode.decode(code)
    rescue OverflowError
      raise ArgumentError.new("not Punycode: #{label}")
    end
  end

  # :nodoc:
  #
  # Where the data of a record holds names.
  NAME_PLACES = {
    "CNAME" => [0], "DNAME" => [0], "ALIAS" => [0], "ANAME" => [0], "NS" => [0], "PTR" => [0],
    "MX" => [1], "SRV" => [3], "SOA" => [0, 1],
  }

  # :nodoc:
  def self.name_places(type : String) : Array(Int32)
    NAME_PLACES.fetch(type) { [] of Int32 }
  end

  # :nodoc:
  #
  # A name as DNS reads it, in small letters and without the dot at the end.
  def self.absolute(name : String, origin : String) : String
    return origin if name == "@"
    return name.rchop.downcase if name.ends_with?('.') && !name.ends_with?("\\.")

    (origin.empty? ? name : "#{name}.#{origin}").downcase
  end
end
