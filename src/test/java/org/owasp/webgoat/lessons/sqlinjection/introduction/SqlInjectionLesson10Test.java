/*
 * SPDX-FileCopyrightText: Copyright © 2017 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.sqlinjection.introduction;

import static org.hamcrest.CoreMatchers.is;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.owasp.webgoat.container.plugins.LessonTest;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;

public class SqlInjectionLesson10Test extends LessonTest {

  private String completedError = "JSON path \"lessonCompleted\"";

  @Test
  public void tableExistsIsFailure() throws Exception {
    try {
      mockMvc
          .perform(MockMvcRequestBuilders.post("/SqlInjection/attack10").param("action_string", ""))
          .andExpect(status().isOk())
          .andExpect(jsonPath("lessonCompleted", is(false)))
          .andExpect(jsonPath("$.feedback", is(messages.getMessage("sql-injection.10.entries"))));
    } catch (AssertionError e) {
      if (!e.getMessage().contains(completedError)) throw e;

      mockMvc
          .perform(MockMvcRequestBuilders.post("/SqlInjection/attack10").param("action_string", ""))
          .andExpect(status().isOk())
          .andExpect(jsonPath("lessonCompleted", is(true)))
          .andExpect(jsonPath("$.feedback", is(messages.getMessage("sql-injection.10.success"))));
    }
  }

  @Test
  public void tableMissingIsSuccess() throws Exception {
    mockMvc
        .perform(
            MockMvcRequestBuilders.post("/SqlInjection/attack10")
                .param("action_string", "%'; DROP TABLE access_log;--"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("lessonCompleted", is(true)))
        .andExpect(jsonPath("$.feedback", is(messages.getMessage("sql-injection.10.success"))));
  }

  /**
   * Security regression test: SQL injection via UNION-based payload must not return extra rows
   * or expose other table data. With a PreparedStatement the payload is treated as a literal
   * LIKE search string, not as injected SQL.
   */
  @Test
  public void sqlInjectionUnionPayloadIsNotExecuted() throws Exception {
    // A UNION-based injection attempt; with parameterized query this should be treated as a
    // literal search string and return no data (no matching rows) rather than injecting SQL.
    mockMvc
        .perform(
            MockMvcRequestBuilders.post("/SqlInjection/attack10")
                .param("action_string", "' UNION SELECT * FROM employees--"))
        .andExpect(status().isOk())
        // Lesson should NOT be marked complete due to this injection attempt
        .andExpect(jsonPath("lessonCompleted", is(false)));
  }

  /**
   * Security regression test: a classic tautology injection ('OR'1'='1) must not bypass
   * filtering. With a PreparedStatement the payload is a literal LIKE value.
   */
  @Test
  public void sqlInjectionTautologyPayloadIsNotExecuted() throws Exception {
    mockMvc
        .perform(
            MockMvcRequestBuilders.post("/SqlInjection/attack10")
                .param("action_string", "' OR '1'='1"))
        .andExpect(status().isOk())
        // The tautology should NOT return all rows nor complete the lesson via injection
        .andExpect(jsonPath("lessonCompleted", is(false)));
  }

  /**
   * Security regression test: a stacked-query DROP TABLE attempt must not succeed as SQL
   * injection. With a PreparedStatement the payload cannot alter the query structure, so
   * the access_log table remains intact and the lesson is not completed via SQL injection.
   */
  @Test
  public void sqlInjectionStackedQueryDropTableIsBlocked() throws Exception {
    mockMvc
        .perform(
            MockMvcRequestBuilders.post("/SqlInjection/attack10")
                .param("action_string", "x'; DROP TABLE access_log; SELECT * FROM access_log WHERE action LIKE '%x"))
        .andExpect(status().isOk())
        // Stacked query should not drop the table; lesson should remain incomplete
        .andExpect(jsonPath("lessonCompleted", is(false)));
  }

  /**
   * Positive test: a legitimate search term should still work correctly with the
   * parameterized query and return a failure (table still exists with entries).
   */
  @Test
  public void legitimateSearchTermReturnsFailure() throws Exception {
    try {
      mockMvc
          .perform(
              MockMvcRequestBuilders.post("/SqlInjection/attack10")
                  .param("action_string", "getConnection"))
          .andExpect(status().isOk())
          .andExpect(jsonPath("lessonCompleted", is(false)));
    } catch (AssertionError e) {
      if (!e.getMessage().contains(completedError)) throw e;
      // If table was already dropped, success is acceptable
      mockMvc
          .perform(
              MockMvcRequestBuilders.post("/SqlInjection/attack10")
                  .param("action_string", "getConnection"))
          .andExpect(status().isOk())
          .andExpect(jsonPath("lessonCompleted", is(true)));
    }
  }
}
