package demo;
import org.apache.logging.log4j.LogManager;
import org.apache.commons.lang3.StringUtils;
import com.google.gson.Gson;
import com.fasterxml.jackson.databind.ObjectMapper;
public class Main {
  public static void main(String[] a) throws Exception {
    System.out.println(LogManager.getLogger(Main.class).getName());
    System.out.println(StringUtils.capitalize("hello"));
    System.out.println(new Gson().toJson(java.util.Map.of("k","v")));
    System.out.println(new ObjectMapper().writeValueAsString(java.util.Map.of("k","v")));
  }
}
